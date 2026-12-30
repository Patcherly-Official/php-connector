<?php
/**
 * Find the PHP code that loads a script on the site's pages.
 *
 * The WordPress and PHP connectors ship the same copy; connectors/php/tests/browser_errors_test.php
 * fails when they differ.
 */

if (!function_exists('patcherly_browser_error_missing_name')) {
    /** Name a "not defined" or "not a function" message says is missing, in every browser's wording, or ''. */
    function patcherly_browser_error_missing_name(string $message): string {
        $message = str_replace("\u{2026}", '...', $message);
        if (!preg_match("/^(?:(\S{1,80}) is not (?:defined|a function)\b|Can't find variable: (\S{1,80}))/", $message, $m)) {
            return '';
        }
        $name = (string) preg_replace('/[^\w$.()\[\]-]+/', '', end($m));
        return in_array($name, ['', 'undefined', 'null'], true) ? '' : $name;
    }
}

if (!function_exists('patcherly_find_script_loaders')) {
    /**
     * PHP lines that load the scripts behind a missing name: first the library's, then the failing script's.
     *
     * The name is missing because of these lines (a dependency, a condition, an address), not
     * because of the script that throws. Two files at most, vendor packages left out, and the
     * search stops after a second: without a result the analysis goes on as before.
     *
     * @param string       $log_line error text as the browser error reports write it
     * @param string       $script   the script that throws
     * @param list<string> $folders  where to look, nearest to the script first
     * @return list<array{0:string,1:int}> file and line
     */
    function patcherly_find_script_loaders(string $log_line, string $script, array $folders): array {
        $missing = preg_match('/^Uncaught \w+: (.+)/', $log_line, $m) ? patcherly_browser_error_missing_name($m[1]) : '';
        if ($missing === '') {
            return [];
        }
        // An address counts as found by its file name; its folder tells two equal names apart.
        $address = static function (string $path): array {
            $parts = array_slice(explode('/', str_replace('\\', '/', $path)), -2);
            $name = preg_quote((string) end($parts), '~');
            return ["(?<![\w.-]){$name}(?![\w-])", preg_quote(implode('/', $parts), '~')];
        };
        $library = [];
        if (preg_match('/^Missing on this page: .*?Scripts that did not load: (.+)$/m', $log_line, $m)) {
            $library = array_map($address, explode(', ', $m[1]));
        } elseif (preg_match('/([A-Za-z]\w{3,})$/', $missing, $m) && strcasecmp($m[1], 'jquery') !== 0) {
            // Nothing failed: a library on disk or a CDN usually has the name in its file name.
            $library = [["(?i)[\w.-]*{$m[1]}[\w.-]*\.js(?!\w)", '$^']];
        }
        $found = [];
        $scanned = 0;
        $until = microtime(true) + 1;
        foreach (array_unique($folders) as $folder) {
            if (!is_dir($folder)) {
                continue;
            }
            $files = new RecursiveIteratorIterator(new RecursiveCallbackFilterIterator(
                new RecursiveDirectoryIterator($folder, FilesystemIterator::SKIP_DOTS),
                static function (SplFileInfo $file): bool {
                    return $file->isDir()
                        ? !$file->isLink() && !preg_match('/^(?:\..*|vendor|node_modules|cache|tests?|uploads)$/i', $file->getFilename())
                        : (bool) preg_match('/\.(?:php|phtml)$/i', $file->getFilename());
                }
            ), RecursiveIteratorIterator::LEAVES_ONLY, RecursiveIteratorIterator::CATCH_GET_CHILD);
            foreach ($files as $file) {
                if (++$scanned > 3000 || microtime(true) > $until) {
                    break 2;
                }
                $code = $file->getSize() <= 524288 ? (string) @file_get_contents($file->getPathname()) : '';
                if (stripos($code, 'script') === false) {
                    continue;
                }
                foreach (array_merge($library, [$address($script)]) as $i => [$name, $folder_name]) {
                    // Not a line that only comments on the script.
                    if (!preg_match("~^(?!\s*(?:\*|//|#|/\*)).*{$name}~m", $code, $hit, PREG_OFFSET_CAPTURE)) {
                        continue;
                    }
                    $score = 1 + preg_match("~{$folder_name}~", $code) + 2 * preg_match('/_script\s*\(|<script\b/i', $code);
                    if ($score > ($found[$i][2] ?? 0)) {
                        $at = $hit[0][1] + strlen($hit[0][0]);
                        $found[$i] = [str_replace('\\', '/', $file->getPathname()), substr_count($code, "\n", 0, $at) + 1, $score];
                    }
                }
            }
        }
        ksort($found);
        $loaders = [];
        foreach ($found as [$path, $line]) {
            $loaders[$path] = $loaders[$path] ?? [$path, $line];
        }
        return array_slice(array_values($loaders), 0, 2);
    }
}
