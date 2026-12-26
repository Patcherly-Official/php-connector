<?php
/**
 * Patch Applicator for PHP Agent
 * Handles parsing and applying unified diff patches to files.
 */

class PatchParseError extends Exception {
}

class PatchApplyError extends Exception {
    /** @var string|null Structured fail code (e.g. source_stale) when known. */
    public $reason = null;

    public function __construct($message = '', $reason = null) {
        parent::__construct($message);
        $this->reason = is_string($reason) && $reason !== '' ? $reason : null;
    }
}

/**
 * True when canApply failed because live file left the patch pre-image (source drift).
 */
function patcherly_is_source_stale_can_apply_error($error) {
    $e = is_string($error) ? $error : '';
    if ($e === '') {
        return false;
    }
    return (stripos($e, 'Context mismatch') !== false)
        || (stripos($e, 'Hunk starts at line') !== false);
}

class FileLock {
    /** A lock this old was left behind by a process that was stopped halfway. */
    private const STALE_SECONDS = 300;

    /**
     * File locking mechanism using lock files.
     */
    private $filePath;
    private $lockFile;
    private $lockHandle = null;
    
    public function __construct($filePath) {
        $this->filePath = $filePath;
        $this->lockFile = $filePath . '.lock';
    }
    
    public function acquire() {
        clearstatcache(true, $this->lockFile);
        if (file_exists($this->lockFile) && time() - (int) @filemtime($this->lockFile) > self::STALE_SECONDS) {
            @unlink($this->lockFile);
        }
        try {
            // Try to create lock file exclusively
            $this->lockHandle = fopen($this->lockFile, 'x');
            if ($this->lockHandle === false) {
                throw new PatchApplyError("File is locked: {$this->filePath}");
            }
            fwrite($this->lockHandle, getmypid() . "\n");
            fflush($this->lockHandle);
            return $this;
        } catch (Exception $e) {
            if (file_exists($this->lockFile)) {
                throw new PatchApplyError("File is locked: {$this->filePath}");
            }
            throw $e;
        }
    }
    
    public function release() {
        if ($this->lockHandle) {
            fclose($this->lockHandle);
            $this->lockHandle = null;
            @unlink($this->lockFile);
        }
    }
}

/** One hunk (block of changes) inside a unified diff. */
class Hunk {
    public $origStart;
    public $origLen;
    public $newStart;
    public $newLen;
    /** @var list<array{type:string,text:string}> Diff-body order (context/removed/added). */
    public $segments;
    /** @var bool Set by locate(): the file already has this change, so applying skips it. */
    public $alreadyApplied = false;
    /** @var bool */
    private $whitespaceOnly;

    /**
     * @param list<array{type:string,text:string}> $segments
     */
    public function __construct($origStart, $origLen, $newStart, $newLen, $segments) {
        $this->origStart = $origStart;
        $this->origLen = $origLen;
        $this->newStart = $newStart;
        $this->newLen = $newLen;
        $this->segments = $segments;
        $trimmed = static function (array $seg): string {
            return trim($seg['text']);
        };
        $this->whitespaceOnly = array_map($trimmed, $this->lines('added')) === array_map($trimmed, $this->lines('removed'));
    }

    /** Index after the last change. Context from there on is decorative: AI diffs often invent it. */
    public function trailingStart(): int {
        for ($i = count($this->segments); $i > 0; $i--) {
            if ($this->segments[$i - 1]['type'] !== 'context') {
                return $i;
            }
        }
        return 0;
    }

    /**
     * The code before the change (leave out 'added') or after it (leave out 'removed').
     *
     * @return list<array{type:string,text:string}>
     */
    public function lines(string $leaveOut): array {
        return array_values(array_filter(
            array_slice($this->segments, 0, $this->trailingStart()),
            static function (array $seg) use ($leaveOut): bool {
                return $seg['type'] !== $leaveOut;
            }
        ));
    }

    /** True when a line of this type has a letter, digit or underscore, so not only blanks and brackets. */
    private static function has_code(array $segments, ?string $type = null): bool {
        foreach ($segments as $seg) {
            if (($type === null || $seg['type'] === $type) && preg_match('/[A-Za-z0-9_]/', $seg['text'])) {
                return true;
            }
        }
        return false;
    }

    /** Indentation, trailing spaces and blank lines may differ, unless they are the change itself. */
    private function line_matches(string $line, array $seg, bool $exact): bool {
        $line = rtrim($line, "\r\n");
        $text = rtrim($seg['text'], "\r\n");
        if ($line === $text) {
            return true;
        }
        if ($exact || ($this->whitespaceOnly && $seg['type'] !== 'context')) {
            return false;
        }
        return trim($line) === trim($text);
    }

    private function matches(array $fileLines, int $start, array $segments, bool $exact = false): bool {
        if ($start < 0 || $start + count($segments) > count($fileLines)) {
            return false;
        }
        foreach ($segments as $i => $seg) {
            if (!$this->line_matches($fileLines[$start + $i], $seg, $exact)) {
                return false;
            }
        }
        return true;
    }

    /** Where the code before the change is: at the header line, else the best match in the file. */
    private function find_original(array $fileLines): ?int {
        $header = $this->origStart - 1;
        $before = $this->lines('added');
        if ($this->matches($fileLines, $header, $before, true)) {
            return $header;
        }
        $starts = self::has_code($before) ? array_keys($fileLines) : [$header];
        $trailing = array_slice($this->segments, $this->trailingStart());
        $best = null;
        $bestRank = null;
        foreach ($starts as $start) {
            if (!$this->matches($fileLines, $start, $before)) {
                continue;
            }
            $rank = [
                (int) !($this->matches($fileLines, $start + count($before), $trailing)
                    || $this->matches($fileLines, $start + count($this->lines('removed')), $trailing)),
                (int) !$this->matches($fileLines, $start, $before, true),
                abs($start - $header),
            ];
            if ($bestRank === null || $rank < $bestRank) {
                $best = $start;
                $bestRank = $rank;
            }
        }
        return $best;
    }

    /** True when the code after the change is at $start and is specific enough to prove it. */
    private function is_applied_at(array $fileLines, int $start, bool $exact): bool {
        $after = $this->lines('removed');
        if (!$this->matches($fileLines, $start, $after, $exact)) {
            return false;
        }
        $trailing = array_slice($this->segments, $this->trailingStart());
        if (self::has_code($after) && self::has_code($trailing)
            && $this->matches($fileLines, $start + count($after), $trailing)) {
            return true;
        }
        return self::has_code($after, 'added')
            && ($exact || $start === $this->newStart - 1 || self::has_code($after, 'context'));
    }

    /** Anchor the hunk at $start, take context from the file and shift the added lines to its indentation. */
    private function adopt_file_whitespace(array $fileLines, int $start): void {
        $trailingStart = $this->trailingStart();
        $reference = null;
        $changeSeen = false;
        $removedSeen = false;
        $line = $start;
        for ($i = 0; $i < $trailingStart; $i++) {
            ['type' => $type, 'text' => $text] = $this->segments[$i];
            if ($type === 'added') {
                $changeSeen = true;
                continue;
            }
            $live = rtrim($fileLines[$line++], "\r\n");
            $this->segments[$i]['text'] = $live;
            // Added lines follow the first removed line, else the context line right above them.
            $isRemoved = $type === 'removed';
            if (trim($live) !== '' && !$removedSeen && ($isRemoved || !$changeSeen || $reference === null)) {
                $reference = [$text, $live];
                $removedSeen = $isRemoved;
            }
        }

        if ($reference !== null) {
            [$patchIndent, $fileIndent] = array_map(static function (string $text): string {
                return substr($text, 0, strspn($text, " \t"));
            }, $reference);
            for ($i = 0; $i < $trailingStart; $i++) {
                ['type' => $type, 'text' => $text] = $this->segments[$i];
                if ($type === 'added' && $patchIndent !== $fileIndent && trim($text) !== '') {
                    $this->segments[$i]['text'] = $fileIndent . (strncmp($text, $patchIndent, strlen($patchIndent)) === 0
                        ? substr($text, strlen($patchIndent))
                        : ltrim($text, " \t"));
                }
            }
        }

        $this->newStart += $start + 1 - $this->origStart;
        $this->origStart = $start + 1;
    }

    /**
     * Find this hunk in the file: anchors it there, or marks it as already applied.
     *
     * @return string|null Error when the file has neither the code before the change nor the code after it.
     */
    public function locate(array $fileLines): ?string {
        $this->alreadyApplied = false;
        $header = $this->origStart - 1;
        $before = $this->lines('added');
        $start = $this->find_original($fileLines);
        $isExact = $start !== null && $this->matches($fileLines, $start, $before, true);
        if ($start !== $header || !$isExact) {
            // The original code may be there again elsewhere, or differ from the new code only in
            // whitespace: the new code wins when it is nearer, or as near and a better match.
            $distance = null;
            foreach (array_keys($fileLines) as $i) {
                if ($this->is_applied_at($fileLines, $i, $start !== null)) {
                    $distance = min($distance ?? PHP_INT_MAX, abs($i + 1 - $this->newStart));
                }
            }
            $this->alreadyApplied = $distance !== null
                && ($start === null || $distance < abs($start - $header) + (int) !$isExact);
            if ($this->alreadyApplied) {
                return null;
            }
            if ($start === null) {
                return $this->mismatch_error($fileLines);
            }
        }

        $this->adopt_file_whitespace($fileLines, $start);
        // A change that only adds lines still finds its original code after it was applied.
        $trailing = array_slice($this->segments, $this->trailingStart());
        $after = $this->lines('removed');
        $grown = count($after) - count($before);
        if ($grown > 0 && $trailing !== [] && $this->matches($fileLines, $start + count($before), $trailing)) {
            // The line added may equal the next one: only both together prove it.
            $this->alreadyApplied = $this->matches($fileLines, $start, $after, true)
                && $this->matches($fileLines, $start + count($after), $trailing)
                && (self::has_code($after, 'added') || self::has_code($trailing));
            return null;
        }
        for ($i = $start - $grown; $grown > 0 && $i <= $start && !$this->alreadyApplied; $i++) {
            $this->alreadyApplied = $this->is_applied_at($fileLines, $i, true);
        }
        return null;
    }

    private function mismatch_error(array $fileLines): string {
        if ($this->origStart < 1) {
            return 'Invalid start line (must be >= 1)';
        }
        $before = $this->lines('added');
        if ($this->origStart - 1 + count($before) > count($fileLines)) {
            return "Hunk starts at line {$this->origStart} but file has only " . count($fileLines) . ' lines';
        }
        $line = $this->origStart;
        foreach ($before as $seg) {
            if (!$this->line_matches($fileLines[$line - 1], $seg, false)) {
                break;
            }
            $line++;
        }
        return "Context mismatch at line {$line}";
    }
}

/** A patch for a single file, composed of one or more hunks. */
class FilePatch {
    public $filePath;
    public $hunks = [];
    
    public function __construct($filePath) {
        $this->filePath = $filePath;
    }
    
    public function addHunk($hunk) {
        $this->hunks[] = $hunk;
    }

    /** True when the last canApplyTo() found every change in the file already. */
    public function isAlreadyApplied(): bool {
        foreach ($this->hunks as $hunk) {
            if (!$hunk->alreadyApplied) {
                return false;
            }
        }
        return $this->hunks !== [];
    }
    
    /**
     * Locate every hunk in the file. Also OK when the patch is already applied.
     *
     * @return array{canApply:bool, error:string|null}
     */
    public function canApplyTo($filePath) {
        if (!file_exists($filePath)) {
            // Missing target is OK only if every hunk is pure additions.
            foreach ($this->hunks as $hunk) {
                if ($hunk->origLen > 0) {
                    return ['canApply' => false, 'error' => 'File does not exist and patch contains deletions'];
                }
            }
            return ['canApply' => true, 'error' => null];
        }

        $content = file_get_contents($filePath);
        if ($content === false) {
            return ['canApply' => false, 'error' => 'Cannot read file'];
        }
        $fileLines = explode("\n", $content);
        foreach ($this->hunks as $i => $hunk) {
            $error = $hunk->locate($fileLines);
            if ($error !== null) {
                return ['canApply' => false, 'error' => 'Hunk ' . ($i + 1) . ": {$error}"];
            }
        }
        return ['canApply' => true, 'error' => null];
    }
}

class PatchApplicator {
    /**
     * Parses and applies unified diff patches.
     */
    
    private $allowedTargetRoots = [];
    
    public function __construct() {
        echo "Initialized PatchApplicator\n";
        $configuredRoots = getenv('PATCHERLY_TARGET_ROOTS') ?: '';
        $roots = array_filter(array_map('trim', explode(PATH_SEPARATOR, $configuredRoots)));
        $roots[] = getcwd();
        $normalized = [];
        foreach ($roots as $root) {
            $resolved = realpath($root) ?: $root;
            if ($resolved && !in_array($resolved, $normalized, true)) {
                $normalized[] = $resolved;
            }
        }
        $this->allowedTargetRoots = $normalized;
    }

    /**
     * Canonical absolute path for prefix checks when the leaf file may not exist yet.
     */
    private function normalizePathForAllowedRootCheck($candidatePath): ?string {
        $candidatePath = (string) $candidatePath;
        $resolved = realpath($candidatePath);
        if ($resolved !== false) {
            return $resolved;
        }
        $base = basename($candidatePath);
        if ($base === '' || $base === '.' || $base === '..') {
            return null;
        }
        $dir = dirname($candidatePath);
        $resolvedDir = realpath($dir);
        if ($resolvedDir === false) {
            return null;
        }
        return $resolvedDir . DIRECTORY_SEPARATOR . $base;
    }

    private function isPathWithinAllowedRoots($candidatePath) {
        $resolved = $this->normalizePathForAllowedRootCheck($candidatePath);
        if ($resolved === null) {
            return false;
        }
        foreach ($this->allowedTargetRoots as $root) {
            if ($resolved === $root) {
                return true;
            }
            $prefix = rtrim($root, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR;
            if (strpos($resolved, $prefix) === 0) {
                return true;
            }
        }
        return false;
    }

    public function parsePatch($patchText) {
        /**
         * Parse unified diff format into FilePatch objects.
         * Throws PatchParseError if patch cannot be parsed.
         */
        $filePatches = [];
        $lines = explode("\n", $patchText);
        
        $i = 0;
        while ($i < count($lines)) {
            // Look for file header: --- a/path
            if (strpos($lines[$i], '---') === 0) {
                if (preg_match('/^---\s+a\/(.+)$/', $lines[$i], $matches) ||
                    preg_match('/^---\s+(.+)$/', $lines[$i], $matches)) {
                    $filePath = trim($matches[1]);
                    
                    // Skip to +++ line
                    $i++;
                    if ($i >= count($lines) || strpos($lines[$i], '+++') !== 0) {
                        throw new PatchParseError("Missing +++ line after --- for {$filePath}");
                    }
                    
                    // Create FilePatch
                    $filePatch = new FilePatch($filePath);
                    
                    // Parse hunks
                    $i++;
                    while ($i < count($lines)) {
                        $line = $lines[$i];
                        
                        // Empty line between hunks
                        if (!trim($line)) {
                            $i++;
                            continue;
                        }
                        
                        // New file header - done with this file
                        if (strpos($line, '---') === 0) {
                            break;
                        }
                        
                        // Hunk header: @@ -orig_start,orig_len +new_start,new_len @@
                        if (strpos($line, '@@') === 0) {
                            list($hunk, $i) = $this->parseHunk($lines, $i);
                            $filePatch->addHunk($hunk);
                            continue;
                        }
                        
                        $i++;
                    }
                    
                    $filePatches[] = $filePatch;
                } else {
                    $i++;
                }
            } else {
                $i++;
            }
        }
        
        if (empty($filePatches)) {
            throw new PatchParseError('No file patches found in patch text');
        }
        
        return $filePatches;
    }
    
    private function parseHunk($lines, $startIdx) {
        /**
         * Parse a hunk from patch lines.
         */
        $hunkHeader = rtrim($lines[$startIdx], "\r\n");
        
        // Parse hunk header: @@ -orig_start,orig_len +new_start,new_len @@ [optional section]
        // Optional trailing text after the second @@ is valid unified-diff (git style).
        if (!preg_match('/^@@\s+-(\d+)(?:,(\d+))?\s+\+(\d+)(?:,(\d+))?\s+@@/', $hunkHeader, $matches)) {
            throw new PatchParseError("Invalid hunk header: {$hunkHeader}");
        }
        
        $origStart = intval($matches[1]);
        $origLen = intval($matches[2] ?? 1);
        $newStart = intval($matches[3]);
        $newLen = intval($matches[4] ?? 1);
        
        $segments = [];
        
        // Parse hunk content
        $i = $startIdx + 1;
        while ($i < count($lines)) {
            $line = $lines[$i];
            
            // End of hunk
            if (strpos($line, '@@') === 0 || strpos($line, '---') === 0) {
                break;
            }
            
            if (strpos($line, ' ') === 0) {
                $segments[] = ['type' => 'context', 'text' => substr($line, 1)];
            } elseif (strpos($line, '-') === 0) {
                $segments[] = ['type' => 'removed', 'text' => substr($line, 1)];
            } elseif (strpos($line, '+') === 0) {
                $segments[] = ['type' => 'added', 'text' => substr($line, 1)];
            } elseif (trim($line) === '') {
                $segments[] = ['type' => 'context', 'text' => ''];
            }
            
            $i++;
        }

        // Blank lines after a hunk are not part of it.
        while ($segments !== [] && end($segments) === ['type' => 'context', 'text' => '']) {
            array_pop($segments);
        }

        return [new Hunk($origStart, $origLen, $newStart, $newLen, $segments), $i];
    }
    
    public function applyPatch($filePatch, $filePath, $dryRun = false, $verifySyntax = true) {
        /**
         * Apply a patch to a file.
         * Returns: ['success' => bool, 'message' => string, 'syntaxErrors' => array|null]
         */
        if (!$this->isPathWithinAllowedRoots($filePath)) {
            return [
                'success' => false,
                'message' => "File path is outside allowed target roots: {$filePath}",
                'syntaxErrors' => null
            ];
        }
        // Check if patch can be applied
        $canApply = $filePatch->canApplyTo($filePath);
        if (!$canApply['canApply']) {
            $out = [
                'success' => false,
                'message' => "Cannot apply patch: {$canApply['error']}",
                'syntaxErrors' => null
            ];
            if (patcherly_is_source_stale_can_apply_error($canApply['error'] ?? '')) {
                $out['reason'] = 'source_stale';
            }
            return $out;
        }
        if ($filePatch->isAlreadyApplied()) {
            return [
                'success' => true,
                'message' => "Patch already applied to {$filePath}",
                'syntaxErrors' => null
            ];
        }
        if (file_exists($filePath) && !is_writable($filePath)) {
            return self::notWritableResult($filePath);
        }
        
        if ($dryRun) {
            return [
                'success' => true,
                'message' => "Dry-run: Patch would be applied successfully to {$filePath}",
                'syntaxErrors' => null
            ];
        }
        
        // Acquire file lock
        $lock = new FileLock($filePath);
        try {
            $lock->acquire();
            
            // Read original file
            $originalContent = file_exists($filePath) ? file_get_contents($filePath) : null;
            if ($originalContent === false) {
                throw new Exception('Cannot read file');
            }
            [$originalLines, $eol] = $this->splitKeepingEol((string) $originalContent);

            // Apply hunks (in reverse order to maintain line numbers)
            $modifiedLines = $originalLines;
            
            // Sort hunks by start line in reverse order
            usort($filePatch->hunks, function($a, $b) {
                return $b->origStart - $a->origStart;
            });
            
            foreach ($filePatch->hunks as $hunk) {
                if (!$hunk->alreadyApplied) {
                    $modifiedLines = $this->applyHunk($hunk, $modifiedLines);
                }
            }
            
            // Write modified file
            $content = preg_replace('/\r?\n/', $eol, implode('', $modifiedLines));

            // Checked before the write, so visitors never get a broken file.
            $syntaxOk = $verifySyntax
                ? $this->verifySyntax($filePath, $content, (string) $originalContent)
                : ['valid' => true, 'errors' => null];
            if (!$syntaxOk['valid']) {
                $lock->release();
                return [
                    'success' => false,
                    'message' => 'Syntax validation failed: ' . implode('; ', $syntaxOk['errors']),
                    'syntaxErrors' => $syntaxOk['errors']
                ];
            }

            if (@file_put_contents($filePath, $content) !== strlen($content)) {
                $lock->release();
                return self::notWritableResult($filePath);
            }
            $lock->release();

            return [
                'success' => true,
                'message' => "Patch applied successfully to {$filePath}",
                'syntaxErrors' => $syntaxOk['errors']
            ];
        } catch (PatchApplyError $e) {
            $lock->release();
            return [
                'success' => false,
                'message' => $e->getMessage(),
                'syntaxErrors' => null
            ];
        } catch (Exception $e) {
            $lock->release();
            echo "Error applying patch: {$e->getMessage()}\n";
            return [
                'success' => false,
                'message' => "Error applying patch: {$e->getMessage()}",
                'syntaxErrors' => null
            ];
        }
    }
    
    /** The write failed: a problem with the file on the site, not with the patch. */
    private static function notWritableResult(string $filePath): array {
        return [
            'success' => false,
            'message' => "The site cannot write to {$filePath}. Check the file's permissions or owner, then retry the fix.",
            'syntaxErrors' => null,
            'reason' => 'file_not_writable',
        ];
    }

    /**
     * Lines with a plain "\n" each, plus the line ending the file uses (written back on save).
     *
     * @return array{0: string[], 1: string}
     */
    private function splitKeepingEol(string $content): array {
        $eol = substr_count($content, "\r\n") * 2 > substr_count($content, "\n") ? "\r\n" : "\n";
        $lines = preg_split('/(?<=\n)/', str_replace("\r\n", "\n", $content), -1, PREG_SPLIT_NO_EMPTY);
        return [$lines ?: [], $eol];
    }

    /** Apply one hunk that locate() has anchored. */
    private function applyHunk($hunk, $fileLines) {
        $startIdx = $hunk->origStart - 1;
        $remainingStart = $startIdx + count($hunk->lines('added'));
        $written = $hunk->lines('removed');
        if ($remainingStart >= count($fileLines)) {
            // The file ends here: the trailing context may be the part that was cut off.
            $written = array_merge($written, array_slice($hunk->segments, $hunk->trailingStart()));
        }
        $newLines = array_map(static function (array $seg): string {
            return rtrim($seg['text'], "\r\n") . "\n";
        }, $written);
        return array_merge(
            array_slice($fileLines, 0, max($startIdx, 0)),
            $newLines,
            array_slice($fileLines, max($remainingStart, 0))
        );
    }

    /**
     * Check the patched code before it is written.
     *
     * @return array{valid:bool, errors:string[]}
     */
    private function verifySyntax($filePath, string $code, string $original) {
        $ext = strtolower(pathinfo($filePath, PATHINFO_EXTENSION));

        if ($ext === 'js' || $ext === 'mjs') {
            // A file our parser cannot read before the patch either says nothing about the patch.
            $error = self::javascriptSyntaxError($code);
            $valid = $error === null || self::javascriptSyntaxError($original) !== null;
            return ['valid' => $valid, 'errors' => $valid ? [] : [$error]];
        }
        if ($ext !== 'php' && $ext !== 'phtml') {
            return ['valid' => true, 'errors' => []];
        }

        try {
            // Parse with TOKEN_PARSE to validate PHP syntax without spawning shell commands.
            token_get_all($code, TOKEN_PARSE);
            return ['valid' => true, 'errors' => []];
        } catch (ParseError $e) {
            return [
                'valid' => false,
                'errors' => ["Syntax parse error on line {$e->getLine()}: {$e->getMessage()}"]
            ];
        } catch (Exception $e) {
            return [
                'valid' => false,
                'errors' => ["Syntax check error: {$e->getMessage()}"]
            ];
        }
    }

    /** First syntax error in JavaScript code, or null when it parses or cannot be checked. */
    private static function javascriptSyntaxError(string $code): ?string {
        // Parsing takes about 100 bytes of memory per byte of code.
        if (strlen($code) > 512 * 1024) {
            return null;
        }
        spl_autoload_register([self::class, 'autoloadJavascriptParser']);
        $found = null;
        try {
            // Browsers read a file as a classic script or as a module; report the attempt that got further.
            foreach (['script', 'module'] as $sourceType) {
                try {
                    \Peast\Peast::latest($code, ['sourceType' => $sourceType])->parse();
                    return null;
                } catch (\Peast\Syntax\Exception $e) {
                    if ($found === null || $e->getPosition()->getIndex() > $found->getPosition()->getIndex()) {
                        $found = $e;
                    }
                }
            }
        } catch (Throwable $e) {
            // The parser itself cannot run here (no mbstring, other encoding): not a syntax error.
            echo "JavaScript not checked: {$e->getMessage()}\n";
            return null;
        } finally {
            spl_autoload_unregister([self::class, 'autoloadJavascriptParser']);
        }
        return "JavaScript syntax error on line {$found->getPosition()->getLine()}: {$found->getMessage()}";
    }

    /** Peast, a JavaScript parser written in PHP, bundled in third-party. */
    public static function autoloadJavascriptParser(string $class): void {
        if (strpos($class, 'Peast\\') === 0) {
            $file = __DIR__ . '/third-party/peast/' . str_replace('\\', '/', $class) . '.php';
            if (is_readable($file)) {
                require_once $file;
            }
        }
    }
}
