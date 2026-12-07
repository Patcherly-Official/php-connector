<?php
/**
 * Log history summary (first-run setup "What already happened").
 *
 * After pairing the agent reads the end of each monitored log once, keeps the
 * error lines of the last N days, groups them here and sends one summary
 * (POST /v1/targets/{id}/history-summary). Nothing from it is ingested as an
 * error. Pure helpers; the agent does the HTTP. Same rules as the WordPress
 * plugin and the Node / Python agents.
 */
declare(strict_types=1);

require_once __DIR__ . '/file_context_reader.php';

const PATCHERLY_HISTORY_LEVEL_RANK = ['fatal' => 0, 'error' => 1, 'warning' => 2, 'deprecated' => 3, 'notice' => 4];

if (!function_exists('patcherly_shared_history_level')) {
    function patcherly_shared_history_level(string $word): string {
        $w = strtolower($word);
        if (preg_match('/fatal|parse|emerg|alert|crit/', $w)) {
            return 'fatal';
        }
        if (strpos($w, 'warn') === 0) {
            return 'warning';
        }
        return in_array($w, ['deprecated', 'notice'], true) ? $w : 'error';
    }
}

if (!function_exists('patcherly_shared_history_parse_event')) {
    /**
     * One error event to {ts, level, message, file, line}, or null when it is not an error.
     *
     * @return array{ts:?int,level:string,message:string,file:?string,line:?int}|null
     */
    function patcherly_shared_history_parse_event(string $event): ?array {
        $lines = preg_split('/\r\n|\n|\r/', $event) ?: [];
        $first = trim((string) ($lines[0] ?? ''));
        if ($first === '') {
            return null;
        }
        $ts = null;
        if (preg_match('/^\[([^\]]+)\]\s*|^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s*/', $first, $m)) {
            $raw = ($m[1] ?? '') !== '' ? $m[1] : ($m[2] ?? '');
            $parsed = strtotime(str_replace(',', '.', $raw));
            if ($parsed !== false) {
                $ts = $parsed;
                $first = substr($first, strlen($m[0]));
            }
        }
        $level = null;
        $message = $first;
        if (preg_match('/^(?:PHP\s+)?(Recoverable fatal error|Fatal error|Parse error|Warning|Deprecated|Notice)\s*:\s*/i', $first, $m)
            || preg_match('/^(?:\w+\.)?(EMERGENCY|ALERT|CRITICAL|FATAL|ERROR|WARNING|WARN|NOTICE|DEPRECATED)(?::\w+:\s*|:\s*|\s+)/', $first, $m)
            || preg_match('/^\[(emerg|alert|crit|critical|fatal|error|warn|warning|notice|deprecated)\]\s*/i', $first, $m)) {
            $level = patcherly_shared_history_level($m[1]);
            $message = substr($first, strlen($m[0]));
        } elseif (preg_match('/\b(error|exception|traceback)\b/i', $first)) {
            $level = preg_match('/\b(uncaught|unhandled)\b/i', $first) ? 'fatal' : 'error';
        }
        if ($level === null) {
            return null;
        }
        // A traceback's first line says nothing: use its exception line.
        if (preg_match('/^Traceback\b/i', $message)) {
            foreach (array_reverse($lines) as $ln) {
                if (preg_match('/^[\w.]+(?:Error|Exception)\b/', trim((string) $ln))) {
                    $message = trim((string) $ln);
                    break;
                }
            }
        }
        $message = (string) preg_replace('/\s+in\s+(?:\/|[A-Za-z]:[\\\\\/])\S+?(?::\d+|\s+on line\s+\d+).*$/i', '', $message);
        $message = trim((string) preg_replace('/\s+/', ' ', $message));
        if ($message === '') {
            return null;
        }
        [$file, $line] = patcherly_shared_extract_source_location($event);
        return [
            'ts'      => $ts,
            'level'   => $level,
            'message' => function_exists('mb_substr') ? mb_substr($message, 0, 500) : substr($message, 0, 500),
            'file'    => is_string($file) && $file !== '' ? $file : null,
            'line'    => $line !== null ? (int) $line : null,
        ];
    }
}

if (!function_exists('patcherly_shared_history_group_events')) {
    /**
     * Groups (fatal first, then by count) of the events newer than $sinceTs.
     *
     * @param string[] $events
     * @return array<int,array<string,mixed>>
     */
    function patcherly_shared_history_group_events(array $events, int $sinceTs, int $maxGroups = 200): array {
        $groups = [];
        foreach ($events as $event) {
            $p = patcherly_shared_history_parse_event((string) $event);
            if ($p === null || ($p['ts'] !== null && $p['ts'] < $sinceTs)) {
                continue;
            }
            $key = $p['level'] . "\0" . $p['message'] . "\0" . $p['file'] . "\0" . $p['line'];
            $seen = $p['ts'] !== null ? gmdate('c', $p['ts']) : null;
            if (!isset($groups[$key])) {
                $groups[$key] = [
                    'level' => $p['level'], 'message' => $p['message'], 'file' => $p['file'], 'line' => $p['line'],
                    'count' => 0, 'first_seen' => $seen, 'last_seen' => $seen,
                ];
            }
            $groups[$key]['count']++;
            if ($seen !== null && ($groups[$key]['first_seen'] === null || $seen < $groups[$key]['first_seen'])) {
                $groups[$key]['first_seen'] = $seen;
            }
            if ($seen !== null && ($groups[$key]['last_seen'] === null || $seen > $groups[$key]['last_seen'])) {
                $groups[$key]['last_seen'] = $seen;
            }
        }
        $list = array_values($groups);
        usort($list, static function (array $a, array $b): int {
            return [PATCHERLY_HISTORY_LEVEL_RANK[$a['level']], -$a['count']] <=> [PATCHERLY_HISTORY_LEVEL_RANK[$b['level']], -$b['count']];
        });
        return array_slice($list, 0, max(0, $maxGroups));
    }
}

if (!function_exists('patcherly_shared_history_read_tail')) {
    /** Text of the last $maxBytes of a log file, without its first partial line. */
    function patcherly_shared_history_read_tail(string $path, int $maxBytes): string {
        if ($maxBytes <= 0 || !is_readable($path)) {
            return '';
        }
        $size = (int) @filesize($path);
        $start = max(0, $size - $maxBytes);
        $fh = @fopen($path, 'rb');
        if ($fh === false) {
            return '';
        }
        try {
            if ($start > 0) {
                fseek($fh, $start);
            }
            $text = (string) stream_get_contents($fh);
        } finally {
            fclose($fh);
        }
        if ($start === 0) {
            return $text;
        }
        $nl = strpos($text, "\n");
        return $nl === false ? '' : substr($text, $nl + 1);
    }
}
