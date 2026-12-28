<?php
/**
 * Browser JavaScript errors for PHP sites without WordPress.
 *
 * The agent runs beside the site, so the site itself has to load this file. One line near
 * the top of the front controller (public/index.php) is enough:
 *
 *     @include '/opt/patcherly-connector/browser_errors.php';
 *
 * For a site without one, set it as `auto_prepend_file` in the site's PHP settings. Remove
 * the line to switch it off.
 *
 * Every HTML page then loads a small script that reports uncaught errors to the same page
 * address. A report is not trusted: the token proves it came from a page of this site, and
 * the file, line and column must exist in a readable script under the document root, with the
 * content the browser ran. What passes is written to the PHP error log, where the agent picks
 * it up. Scripts with a reported error get their file time in the address, so a fix reaches
 * visitors whose browser kept the old copy.
 */

declare(strict_types=1);

if (!class_exists('PatcherlyBrowserErrors', false)) {

final class PatcherlyBrowserErrors
{
    /** Marks a report in the PHP error log. */
    public const LOG_MARKER = '[patcherly-browser-error]';

    private const PARAM = 'patcherly_browser_errors';
    /** The script with the token is cached for an hour, open tabs live longer. */
    private const TOKEN_DAYS = 7;
    /** Different errors accepted per hour: for the whole site, and from one visitor. */
    private const PER_HOUR = 30;
    private const PER_VISITOR = 10;
    /** Scripts that keep the file time in their address. */
    private const MAX_FOLLOWED = 200;
    /** A longer line means a compressed file: a patch there would be unreadable. */
    private const MAX_LINE = 1000;
    private const MAX_FILE = 2097152;
    /** PHP-FPM splits longer log lines. */
    private const MAX_LOG_BYTES = 900;

    /** Answers the script and its reports; adds the script to every other HTML page. */
    public static function boot(): void
    {
        if (PHP_SAPI === 'cli' || !isset($_SERVER['REQUEST_URI'])) {
            return;
        }
        $action = $_GET[self::PARAM] ?? null;
        $method = $_SERVER['REQUEST_METHOD'] ?? '';
        if ($action === 'js' && $method === 'GET') {
            self::sendScript();
            exit;
        }
        if ($action === 'report' && $method === 'POST') {
            // Always the same answer: it tells a sender nothing about files on this server.
            http_response_code(204);
            try {
                self::accept($_POST);
            } catch (\Throwable $e) {
                error_log('[patcherly] browser error report failed: ' . $e->getMessage());
            }
            exit;
        }
        if ($method === 'GET') {
            ob_start([self::class, 'addScriptToPage']);
        }
    }

    /** Output callback: puts the script tag first in <head>, and the file time in reported scripts. */
    public static function addScriptToPage(string $html): string
    {
        static $isPage = false;
        if ($isPage) {
            return self::refreshReportedScripts($html); // The rest of a page sent in parts.
        }
        if (stripos($html, '<head') === false) {
            return $html;
        }
        foreach (array_merge(headers_list(), ['content-type: ' . ini_get('default_mimetype')]) as $header) {
            $header = strtolower($header);
            // A fixed length or compressed output can't be changed any more.
            if (strpos($header, 'content-length:') === 0 || strpos($header, 'content-encoding:') === 0) {
                return $html;
            }
            if (strpos($header, 'content-type:') === 0) {
                if (strpos($header, 'text/html') === false) {
                    return $html;
                }
                break;
            }
        }
        $src = self::requestPath() . '?' . self::PARAM . '=js';
        $tag = '<script src="' . htmlspecialchars($src, ENT_QUOTES) . '"></script>';
        $out = preg_replace('/<head(?:\s[^>]*)?>/i', '$0' . addcslashes($tag, '\\$'), $html, 1, $count);
        if ($count !== 1 || !is_string($out)) {
            return $html;
        }
        $isPage = true;
        return self::refreshReportedScripts($out);
    }

    private static function refreshReportedScripts(string $html): string
    {
        try {
            $files = self::state(static function (array &$state): array {
                return $state['files'] ?? [];
            });
        } catch (\Throwable $e) {
            return $html; // No list: the page stays as it is.
        }
        return $files === [] ? $html : self::addFileTimes(
            $html,
            $files,
            (string) ($_SERVER['DOCUMENT_ROOT'] ?? ''),
            (string) ($_SERVER['HTTP_HOST'] ?? ''),
            self::requestPath()
        );
    }

    /**
     * Browsers keep a script for as long as its address stays the same. The address of the
     * scripts in $files gets the file time, so it changes with the file.
     *
     * @param array<string,int> $files script paths as keys
     */
    public static function addFileTimes(string $html, array $files, string $documentRoot, string $host, string $page): string
    {
        $out = preg_replace_callback(
            '~(<script\b[^>]*?\ssrc\s*=\s*)(["\'])([^"\']+)\2~i',
            static function (array $m) use ($files, $documentRoot, $host, $page): string {
                $url = trim(html_entity_decode($m[3], ENT_QUOTES));
                if (preg_match('~^(?:https?:)?//~i', $url)) {
                    $full = $url;
                } else {
                    $path = ($url[0] === '/' ? '' : substr($page, 0, (int) strrpos($page, '/') + 1)) . $url;
                    do { // As the browser does: the folders of a page address may not exist on disk.
                        $path = (string) preg_replace('~/(?!\.\./)[^/?#]+/\.\./~', '/', $path, -1, $steps);
                    } while ($steps > 0);
                    $full = "http://{$host}{$path}";
                }
                $file = self::scriptUrlToPath($full, $documentRoot, $host);
                if ($file === null || !isset($files[$file])) {
                    return $m[0];
                }
                [$address, $hash] = explode('#', $url, 2) + [1 => null];
                $address .= (strpos($address, '?') === false ? '?' : '&') . 'patcherly=' . (int) @filemtime($file);
                return $m[1] . $m[2] . htmlspecialchars($address . ($hash === null ? '' : "#{$hash}"), ENT_QUOTES) . $m[2];
            },
            $html
        );
        return is_string($out) ? $out : $html;
    }

    private static function sendScript(): void
    {
        $config = [
            'url' => self::requestPath() . '?' . self::PARAM . '=report',
            'token' => self::token(),
        ];
        header('Content-Type: application/javascript; charset=utf-8');
        header('Cache-Control: private, max-age=3600');
        header('X-Content-Type-Options: nosniff');
        echo 'window.PATCHERLY_BROWSER_ERRORS=' . json_encode($config) . ";\n";
        readfile(__DIR__ . '/lib/browser_errors.js');
    }

    private static function requestPath(): string
    {
        // One slash: "//host" would be another site.
        return '/' . ltrim((string) strtok((string) $_SERVER['REQUEST_URI'], '?'), '/');
    }

    /** @param array<string,mixed> $report */
    private static function accept(array $report): void
    {
        if ((int) ($_SERVER['CONTENT_LENGTH'] ?? 0) > 16384
            || !is_string($report['token'] ?? null)
            || !self::tokenValid($report['token'])) {
            return;
        }
        $root = (string) ($_SERVER['DOCUMENT_ROOT'] ?? '');
        $error = self::toLogLine($report, $root, (string) ($_SERVER['HTTP_HOST'] ?? ''));
        if ($error === null
            || !self::withinLimits($error['key'], (string) ($_SERVER['REMOTE_ADDR'] ?? ''))) {
            return;
        }
        error_log(self::encode($error['log_line'], time()));
        self::state(static function (array &$state) use ($error): void {
            if (count($state['files'] ?? []) < self::MAX_FOLLOWED) {
                $state['files'][$error['file']] = 1;
            }
        });
    }

    /** One short line, so that no log format can cut or escape it. */
    public static function encode(string $logLine, int $time): string
    {
        $rows = explode("\n", $logLine);
        do {
            $line = self::LOG_MARKER . " {$time} " . base64_encode((string) gzdeflate(implode("\n", $rows), 9));
        } while (strlen($line) > self::MAX_LOG_BYTES && count($rows) > 2 && array_pop($rows) !== null);
        return $line;
    }

    /**
     * The error in a line of the PHP error log and when it was reported, or null when the
     * line is something else.
     *
     * @return array{0:string, 1:int}|null
     */
    public static function decode(string $line): ?array
    {
        $at = strpos($line, self::LOG_MARKER);
        if ($at === false || !preg_match('~\G (\d{1,12}) ([A-Za-z0-9+/]+=*)~', $line, $m, 0, $at + strlen(self::LOG_MARKER))) {
            return null;
        }
        $text = @gzinflate((string) base64_decode($m[2], true), 16384);
        return is_string($text) && strpos($text, 'Uncaught ') === 0 ? [$text, (int) $m[1]] : null;
    }

    /** Signed day stamp, the same for every visitor of that day. */
    public static function token(?int $day = null): string
    {
        $day = $day ?? intdiv(time(), 86400);
        $secret = self::state(static function (array &$state): string {
            return $state['secret'];
        });
        return $day . '.' . hash_hmac('sha256', 'patcherly_browser_error|' . $day, (string) $secret);
    }

    public static function tokenValid(string $token): bool
    {
        // Only the part before the dot: "20813.5e1..." as a number is something else.
        $day = (int) strtok($token, '.');
        $age = intdiv(time(), 86400) - $day;
        return $age >= 0 && $age <= self::TOKEN_DAYS && hash_equals(self::token($day), $token);
    }

    /** Disk path of a readable script served from the document root, or null. */
    public static function scriptUrlToPath(string $url, string $documentRoot, string $host): ?string
    {
        $path = rawurldecode((string) parse_url($url, PHP_URL_PATH));
        return substr($path, -3) === '.js' && substr($path, -7) !== '.min.js'
            ? self::urlToPath($url, $documentRoot, $host)
            : null;
    }

    /** Disk path of a file served from the document root, or null. */
    private static function urlToPath(string $url, string $documentRoot, string $host): ?string
    {
        $parts = parse_url($url);
        $path = is_array($parts) ? rawurldecode((string) ($parts['path'] ?? '')) : '';
        $from = strtolower((string) ($parts['host'] ?? '') . (isset($parts['port']) ? ':' . $parts['port'] : ''));
        $root = realpath($documentRoot);
        if ($from !== strtolower($host) || $documentRoot === '' || $root === false) {
            return null;
        }
        $file = realpath($root . '/' . ltrim($path, '/'));
        $prefix = rtrim(str_replace('\\', '/', $root), '/') . '/';
        // Compared after realpath: ".." and links can't lead out of the document root.
        if ($file === false || !is_file($file) || strpos(str_replace('\\', '/', $file), $prefix) !== 0) {
            return null;
        }
        return $file;
    }

    /** True when that line and column exist in the file and the file is not compressed. */
    public static function locationExists(string $file, int $line, int $column): bool
    {
        if ($line < 1 || (int) @filesize($file) > self::MAX_FILE) {
            return false;
        }
        $lines = @file($file, FILE_IGNORE_NEW_LINES);
        if (!is_array($lines) || !isset($lines[$line - 1])) {
            return false;
        }
        $length = strlen($lines[$line - 1]);
        return $length <= self::MAX_LINE && $column >= 0 && $column <= $length + 1;
    }

    /**
     * Log line for a browser report, or null when no readable script of this site is behind it.
     * Same rules as patcherly_browser_error_to_log_line() in the WordPress connector.
     *
     * @param array<string,mixed> $report name, message, stack, url, line, column, files, failed
     * @return array{log_line:string, file:string, line:int, key:string}|null
     */
    public static function toLogLine(array $report, string $documentRoot, string $host): ?array
    {
        $text = static function (string $key, int $max) use ($report): string {
            $value = is_scalar($report[$key] ?? null) ? substr((string) $report[$key], 0, $max) : '';
            return (string) preg_replace('/[^\x20-\x7E\n\x{A0}-\x{10FFFF}]+/u', ' ', (string) @iconv('UTF-8', 'UTF-8//IGNORE', $value));
        };
        $checksums = (array) json_decode($text('files', 6000), true);
        $frames = [];
        $found = null;
        $stack = array_slice(explode("\n", $text('stack', 8000)), 0, 30);
        // Syntax errors have no frames: the browser only gives the file and position.
        $stack[] = $text('url', 900) . ':' . (int) $text('line', 10) . ':' . (int) $text('column', 10);
        foreach ($stack as $i => $row) {
            // Chrome: "at fn (URL:1:2)", Firefox and Safari: "fn@URL:1:2".
            if (strlen($row) > 1000 || !preg_match('~^\s*(?:at\s+)?(.*?)[@(\s]*(https?://[^\s()]+):(\d{1,7}):(\d{1,7})\)?\s*$~', $row, $m)) {
                continue;
            }
            if ($i === count($stack) - 1 && $frames !== []) {
                break;
            }
            $name = trim((string) preg_replace('/[^\w$.<>\[\] ]+/', '', substr($m[1], 0, 80)));
            $name = $name !== '' ? $name : '<anonymous>';
            $file = self::scriptUrlToPath($m[2], $documentRoot, $host);
            $checksum = $checksums[$m[2]] ?? null;
            if ($file !== null && ($checksum !== null || $found === null) && $checksum !== hash_file('crc32b', $file)) {
                return null;
            }
            if ($file !== null && $checksum !== null && self::locationExists($file, (int) $m[3], (int) $m[4])) {
                $found = $found ?? ['file' => $file, 'line' => (int) $m[3]];
                $frames[] = "    at {$name} ({$file}:{$m[3]}:{$m[4]})";
            } else {
                $script = basename((string) parse_url($m[2], PHP_URL_PATH));
                $frames[] = "    at {$name} [" . preg_replace('/[^\w.-]+/', '', $script) . ']';
            }
        }
        if ($found === null) {
            return null;
        }
        $type = $text('name', 60);
        $type = preg_match('/^\w*(?:Error|Exception)$/', $type) ? $type : 'Error';
        // Addresses in a message can carry a visitor's query string.
        $message = (string) preg_replace('~(https?://[^\s?#]+)[?#]\S*~', '$1', $text('message', 300));
        $message = trim((string) preg_replace('/\s+/', ' ', $message));
        $found['key'] = $found['file'] . ':' . $found['line'];
        $cause = '';
        $missing = self::missingName($message);
        if ($missing !== '') {
            $failed = [];
            foreach (array_slice(explode("\n", $text('failed', 3000)), 0, 10) as $url) {
                if (self::urlToPath($url, $documentRoot, $host) !== null) {
                    return null; // The file is there: this visitor's connection or blocker, nothing to fix.
                }
                $parts = parse_url($url);
                if (is_array($parts) && isset($parts['host'])) {
                    $failed[] = substr((string) preg_replace('~[^\w./-]+~', '', $parts['host'] . ($parts['path'] ?? '')), 0, 120);
                }
            }
            if ($failed !== []) {
                // One line the API groups by: every file that needs the name has the same cause.
                $cause = "Missing on this page: {$missing}. Scripts that did not load: "
                    . implode(', ', array_slice(array_unique($failed), 0, 3)) . "\n";
                $found['key'] = 'missing:' . $missing;
            }
        }
        $found['log_line'] = "Uncaught {$type}: {$message}\n" . $cause . implode("\n", array_slice($frames, 0, 15));

        // A path inside the message must not redirect the report to another file.
        require_once __DIR__ . '/lib/file_context_reader.php';
        return patcherly_shared_extract_source_location($found['log_line']) === [$found['file'], $found['line']]
            ? $found
            : null;
    }

    /** Name a "not defined" or "not a function" message says is missing, in every browser's wording, or ''. */
    private static function missingName(string $message): string
    {
        $message = str_replace("\u{2026}", '...', $message);
        if (!preg_match("/^(?:(\S{1,80}) is not (?:defined|a function)\b|Can't find variable: (\S{1,80}))/", $message, $m)) {
            return '';
        }
        $name = (string) preg_replace('/[^\w$.()\[\]-]+/', '', end($m));
        return in_array($name, ['', 'undefined', 'null'], true) ? '' : $name;
    }

    /** Once per place (or missing name) per hour, with a cap for one visitor and for the site. */
    public static function withinLimits(string $key, string $visitor): bool
    {
        return (bool) self::state(static function (array &$state) use ($key, $visitor): bool {
            if (($state['until'] ?? 0) <= time()) {
                $state = ['until' => time() + 3600, 'seen' => [], 'visitors' => []] + $state;
            }
            $seenKey = md5($key);
            $visitorKey = substr(hash_hmac('sha256', $visitor, $state['secret']), 0, 16);
            $fromVisitor = $state['visitors'][$visitorKey] ?? 0;
            if (isset($state['seen'][$seenKey])
                || count($state['seen']) >= self::PER_HOUR
                || $fromVisitor >= self::PER_VISITOR) {
                return false;
            }
            $state['seen'][$seenKey] = 1;
            $state['visitors'][$visitorKey] = $fromVisitor + 1;
            return true;
        });
    }

    /**
     * Run $use on the site's small state file (token secret, counters, reported scripts), locked, and save changes.
     *
     * @return mixed
     */
    private static function state(callable $use)
    {
        $file = sys_get_temp_dir() . '/patcherly-browser-errors-'
            . substr(md5(__DIR__ . '|' . ($_SERVER['DOCUMENT_ROOT'] ?? '') . '|' . self::userId()), 0, 16) . '.json';
        $mask = umask(0077);
        $handle = is_link($file) ? false : @fopen($file, 'c+');
        umask($mask);
        // The folder is shared: never use a file that another user of the server put there.
        if ($handle === false || (function_exists('posix_geteuid') && (fstat($handle)['uid'] ?? -1) !== posix_geteuid())) {
            throw new \RuntimeException("cannot use {$file}");
        }
        try {
            flock($handle, LOCK_EX);
            $before = (string) stream_get_contents($handle);
            $state = json_decode($before, true);
            if (!is_array($state) || !is_string($state['secret'] ?? null)) {
                $state = ['secret' => bin2hex(random_bytes(32))];
            }
            $result = $use($state);
            $after = (string) json_encode($state);
            if ($after !== $before) {
                rewind($handle);
                ftruncate($handle, 0);
                fwrite($handle, $after);
            }
            return $result;
        } finally {
            fclose($handle);
        }
    }

    private static function userId(): string
    {
        return function_exists('posix_geteuid') ? (string) posix_geteuid() : get_current_user();
    }
}

PatcherlyBrowserErrors::boot();

}
