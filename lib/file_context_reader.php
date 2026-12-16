<?php
/**
 * Read bounded sanitized file excerpts at ingest time (library-only, no HTTP).
 */
declare(strict_types=1);

require_once __DIR__ . '/../sanitizer.php';

if (!function_exists('patcherly_shared_file_context_allowed_roots')) {
    /** @return list<string> */
    function patcherly_shared_file_context_allowed_roots(): array {
        $roots = [];
        $cwd = getcwd();
        if (is_string($cwd) && $cwd !== '') {
            $real = realpath($cwd);
            if ($real !== false) {
                $roots[] = $real;
            }
        }
        $env = getenv('PATCHERLY_TARGET_ROOTS') ?: '';
        if ($env !== '') {
            foreach (explode(PATH_SEPARATOR, $env) as $part) {
                $part = trim($part);
                if ($part === '') {
                    continue;
                }
                $real = realpath($part);
                if ($real !== false) {
                    $roots[] = $real;
                }
            }
        }
        return array_values(array_unique($roots));
    }
}

if (!function_exists('patcherly_shared_path_is_within')) {
    function patcherly_shared_path_is_within(string $candidate, string $root): bool {
        if ($candidate === '' || $root === '') {
            return false;
        }
        $rootReal = realpath($root);
        if ($rootReal === false) {
            return false;
        }
        $rootWithSep = rtrim($rootReal, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR;
        return $candidate === $rootReal || strpos($candidate, $rootWithSep) === 0;
    }
}

if (!function_exists('patcherly_shared_file_context_path_allowed')) {
    function patcherly_shared_file_context_path_allowed(string $realPath): bool {
        foreach (patcherly_shared_file_context_allowed_roots() as $root) {
            if (patcherly_shared_path_is_within($realPath, $root)) {
                return true;
            }
        }
        return false;
    }
}

if (!function_exists('patcherly_shared_extract_source_location')) {
    /**
     * Deepest useful (path, line) from a log/traceback fragment.
     * Prefer last Python File/line; PHP #0; first Node at.
     *
     * @return array{0:?string,1:?int}
     */
    function patcherly_shared_extract_source_location(string $errorContext): array {
        if ($errorContext === '') {
            return [null, null];
        }
        if (preg_match_all(
            '/File\s+["\']([^"\']+)["\']\s*,\s*line\s+(\d+)/i',
            $errorContext,
            $matches,
            PREG_SET_ORDER
        ) && $matches) {
            $last = $matches[count($matches) - 1];
            return [$last[1], (int) $last[2]];
        }
        // PHP fatals put the throw site in "in /path:line" before #0..#N caller frames.
        // Prefer that site over #0 (often the router), or AI gets the wrong file snapshot.
        if (preg_match_all(
            '/\bin\s+((?:\/|[A-Za-z]:[\\\\\/])[^\s:]+?\.\w+)(?::(\d+)|\s+on line\s+(\d+))/i',
            $errorContext,
            $matches,
            PREG_SET_ORDER
        ) && $matches) {
            $first = $matches[0];
            $line = $first[2] !== '' ? $first[2] : ($first[3] ?? '');
            return [$first[1], $line !== '' ? (int) $line : null];
        }
        if (preg_match_all(
            '/#(\d+)\s+((?:\/|[A-Za-z]:[\\\\\/])[^\s(]+?\.\w+)\((\d+)\)/',
            $errorContext,
            $matches,
            PREG_SET_ORDER
        ) && $matches) {
            $best = null;
            foreach ($matches as $m) {
                $idx = (int) $m[1];
                if ($best === null || $idx < $best[0]) {
                    $best = [$idx, $m[2], (int) $m[3]];
                }
            }
            if ($best !== null) {
                return [$best[1], $best[2]];
            }
        }
        if (preg_match('/\(((?:file:\/\/)?(?:\/|[A-Za-z]:[\\\\\/])[^\s()]+?\.\w+):(\d+)(?::\d+)?\)/', $errorContext, $m)) {
            return [$m[1], (int) $m[2]];
        }
        if (preg_match('/\bat\s+(?:file:\/\/)?((?:\/|[A-Za-z]:[\\\\\/])[^\s()]+?\.\w+):(\d+)(?::\d+)?/', $errorContext, $m)) {
            return [$m[1], (int) $m[2]];
        }
        if (preg_match('/@((?:\/|[A-Za-z]:[\\\\\/])[^\s:@]+?\.\w+):(\d+)(?::\d+)?/', $errorContext, $m)) {
            return [$m[1], (int) $m[2]];
        }
        if (preg_match_all('/File\s+["\']([^"\']+)["\']/', $errorContext, $matches) && !empty($matches[1])) {
            return [$matches[1][count($matches[1]) - 1], null];
        }
        return [null, null];
    }
}

if (!function_exists('patcherly_shared_extract_line_number')) {
    function patcherly_shared_extract_line_number(string $errorContext): ?int {
        [, $line] = patcherly_shared_extract_source_location($errorContext);
        if ($line !== null) {
            return $line;
        }
        $patterns = [
            '/on line\s+(\d+)/i',
            '/:(\d+)(?::\d+)?\s/',
            '/\((\d+)\)\s*$/',
            '/, line (\d+)/i',
        ];
        $last = null;
        foreach ($patterns as $pattern) {
            if (preg_match_all($pattern, $errorContext, $matches) && !empty($matches[1])) {
                $last = (int) $matches[1][count($matches[1]) - 1];
                break;
            }
        }
        return $last;
    }
}

if (!function_exists('patcherly_shared_extract_file_path_from_log')) {
    function patcherly_shared_extract_file_path_from_log(string $errorContext): ?string {
        [$path] = patcherly_shared_extract_source_location($errorContext);
        return $path;
    }
}

if (!function_exists('patcherly_shared_read_file_context_excerpt')) {
    /** @return array<string,mixed>|null */
    function patcherly_shared_read_file_context_excerpt(
        string $filePath,
        ?int $lineNumber = null,
        int $contextLines = 50
    ): ?array {
        $filePath = trim($filePath);
        if ($filePath === '') {
            return null;
        }
        $contextLines = max(1, min(500, $contextLines));
        $realPath = realpath($filePath);
        if ($realPath === false || !is_file($realPath)) {
            return null;
        }
        if (!patcherly_shared_file_context_path_allowed($realPath)) {
            return null;
        }
        $fileContents = @file_get_contents($realPath);
        if ($fileContents === false) {
            return null;
        }
        $lines = explode("\n", $fileContents);
        $totalLines = count($lines);
        $startLine = 1;
        $endLine = $totalLines;
        if ($lineNumber !== null && $lineNumber > 0) {
            $startLine = max(1, $lineNumber - $contextLines);
            $endLine = min($totalLines, $lineNumber + $contextLines);
        }
        $extractedLines = array_slice($lines, $startLine - 1, $endLine - $startLine + 1);
        $content = implode("\n", $extractedLines);
        $result = \Patcherly\Connector\Sanitizer::sanitizeSensitiveData($content);
        return [
            'content' => $result['sanitized_content'],
            'redacted_ranges' => \Patcherly\Connector\Sanitizer::toAbsoluteRanges($result['redacted_lines'], $startLine),
            'start_line' => $startLine,
            'end_line' => $endLine,
            'total_lines' => $totalLines,
            'file_path' => $filePath,
            'line_number' => $lineNumber,
        ];
    }
}

if (!function_exists('patcherly_shared_build_ingest_file_context')) {
    /** @return array<string,mixed>|null */
    function patcherly_shared_build_ingest_file_context(
        string $logLine,
        string $captureSource = 'log_monitor',
        ?string $filePath = null,
        ?int $lineNumber = null,
        int $contextLines = 50
    ): ?array {
        if ($filePath === null || $filePath === '') {
            $filePath = patcherly_shared_extract_file_path_from_log($logLine);
        }
        if (!$filePath) {
            return null;
        }
        if ($lineNumber === null) {
            $lineNumber = patcherly_shared_extract_line_number($logLine);
        }
        $excerpt = patcherly_shared_read_file_context_excerpt($filePath, $lineNumber, $contextLines);
        if ($excerpt === null) {
            return null;
        }
        $excerpt['capture_source'] = $captureSource;
        return $excerpt;
    }
}

if (!function_exists('patcherly_shared_enrich_ingest_payload_with_file_context')) {
    /** @param array<string,mixed> $payload */
    function patcherly_shared_enrich_ingest_payload_with_file_context(
        array $payload,
        string $logLine,
        string $captureSource = 'log_monitor',
        ?string $filePath = null,
        ?int $lineNumber = null
    ): array {
        $ctx = patcherly_shared_build_ingest_file_context(
            $logLine,
            $captureSource,
            $filePath,
            $lineNumber
        );
        if ($ctx !== null) {
            $payload['ingest_file_context'] = $ctx;
        }
        return $payload;
    }
}
