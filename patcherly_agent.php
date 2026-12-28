<?php
/**
 * PHP Agent — long-running poll loop for Patcherly (error ingest, apply, rollback).
 *
 * Pair first with the CLI (`patcherly login` / `php patcherly_cli.php login`).
 * This file does not accept login/logout argv; use patcherly_cli.php for OAuth.
 *
 * Usage:
 *   php patcherly_agent.php
 *   php -S 127.0.0.1:8083 patcherly_agent.php   # optional local file-content / approvals
 */

// Default API host when SERVER_URL / PATCHERLY_API_BASE are unset.
define('DEFAULT_API_URL', 'https://api.patcherly.com');
require_once __DIR__ . '/lib/ingest_severity.php';
require_once __DIR__ . '/lib/file_context_reader.php';
require_once __DIR__ . '/lib/api_paths.php';
require_once __DIR__ . '/lib/hmac_timestamp.php';
require_once __DIR__ . '/lib/error_event_extract.php';
require_once __DIR__ . '/lib/http_error_detail.php';
require_once __DIR__ . '/lib/SelfUpdate.php';
require_once __DIR__ . '/browser_errors.php';

/**
 * True when the operator pinned the API host via SERVER_URL or PATCHERLY_API_BASE.
 */
function patcherly_agent_is_explicit_server_url(): bool {
    $server = getenv('SERVER_URL');
    $apiBase = getenv('PATCHERLY_API_BASE');
    return (is_string($server) && $server !== '') || (is_string($apiBase) && $apiBase !== '');
}

/**
 * Canonical API base for outbound calls (data plane + OAuth refresh).
 */
function patcherly_agent_configured_server_url(): string {
    $raw = getenv('SERVER_URL') ?: getenv('PATCHERLY_API_BASE') ?: DEFAULT_API_URL;
    return rtrim($raw, '/');
}
/**
 * Bumped automatically by setup/git-hooks/bump_version_from_branch.py (pre-commit) and the
 * update-release-latest.yml workflow so the value baked into every released tarball matches
 * the connector release version. Reported to the API on every context upload.
 */
require_once __DIR__ . '/connector_version.php';

// Load .env file if it exists
function loadEnvFile() {
    $envFiles = [
        __DIR__ . '/.env',
        dirname(__DIR__) . '/.env',
        getcwd() . '/.env'
    ];
    foreach ($envFiles as $envFile) {
        if (file_exists($envFile)) {
            $lines = file($envFile, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
            foreach ($lines as $line) {
                $line = trim($line);
                if ($line && substr($line, 0, 1) !== '#' && strpos($line, '=') !== false) {
                    list($key, $value) = explode('=', $line, 2);
                    $key = trim($key);
                    $value = trim($value);
                    // Remove quotes if present
                    if ((substr($value, 0, 1) === '"' && substr($value, -1) === '"') ||
                        (substr($value, 0, 1) === "'" && substr($value, -1) === "'")) {
                        $value = substr($value, 1, -1);
                    }
                    if ($key && !getenv($key)) {
                        putenv("$key=$value");
                    }
                }
            }
            break; // Only load first found .env file
        }
    }
}
loadEnvFile();

class PHPAgent {
    /** One-time log history summary sent (or not wanted) for this run. */
    private bool $historySummaryDone = false;

    /**
     * v1.47 log-path policy: connector-side allow-list of root prefixes.
     * Mirrors a strict subset of server/app/core/log_path_policy.py.
     */
    private const ALLOWED_LOG_PATH_ROOTS = [
        '/var/log/', '/var/www/', '/srv/', '/opt/', '/home/', '/tmp/', '/app/',
        'logs/', 'log/', 'storage/logs/', 'app/logs/',
    ];

    /**
     * Strict log-path validator. Throws RuntimeException on rejection so the
     * caller can decide to skip vs warn vs abort startup.
     *
     * Site-root single-basename inputs ("debug.log", "/_error_log.log") are
     * accepted when they resolve safely under the connector's working
     * directory. Mirrors the server-side ``./`` SITE_ROOT_TOKEN sentinel in
     * ``server/app/core/log_path_policy.py`` for shared-hosting / WP Engine
     * deployments where the operator can only see paths starting at the
     * application root.
     */
    public static function validateLogPath($path): void {
        if (!is_string($path)) throw new \RuntimeException('path is not a string');
        $stripped = trim($path);
        if ($stripped === '') throw new \RuntimeException('empty path');
        if (strpos($stripped, "\0") !== false) throw new \RuntimeException('NUL byte in path');
        $segs = explode('/', str_replace('\\', '/', $stripped));
        if (in_array('..', $segs, true)) throw new \RuntimeException("traversal segment ('..')");
        if (preg_match('#^[a-z][a-z0-9+.-]*://#i', $stripped)) throw new \RuntimeException('stream wrapper not allowed');
        $base = basename($stripped);
        if ($base !== '' && $base[0] === '.') throw new \RuntimeException('dot-prefixed basename is not allowed');

        // Site-root single-basename short-circuit. Strip a single leading slash
        // and resolve under getcwd(); if the candidate stays inside CWD it
        // cannot escape by construction (no internal separators were allowed).
        $norm_input = ltrim(str_replace('\\', '/', $stripped), '/');
        $is_site_root_basename = ($norm_input !== '' && strpos($norm_input, '/') === false);
        if ($is_site_root_basename) {
            $cwd = getcwd();
            if ($cwd !== false && $cwd !== '') {
                $cwd_real = realpath($cwd);
                if ($cwd_real === false) $cwd_real = $cwd;
                $candidate = rtrim($cwd_real, '/\\') . DIRECTORY_SEPARATOR . $norm_input;
                $candidate_real = realpath($candidate);
                if ($candidate_real === false) $candidate_real = $candidate;
                $candidate_norm = str_replace('\\', '/', $candidate_real);
                $cwd_norm = rtrim(str_replace('\\', '/', $cwd_real), '/');
                if ($candidate_norm === $cwd_norm || strpos($candidate_norm, $cwd_norm . '/') === 0) {
                    return;
                }
            }
        }

        $resolved = realpath($stripped);
        if ($resolved === false) {
            // File may not exist yet - fall back to a structural normalization.
            $resolved = $stripped;
        }
        $norm = str_replace('\\', '/', $resolved);
        $ok = false;
        foreach (self::ALLOWED_LOG_PATH_ROOTS as $root) {
            if (strpos($norm, $root) === 0 || strpos(ltrim($norm, '/'), ltrim($root, '/')) === 0) {
                $ok = true;
                break;
            }
        }
        if (!$ok) throw new \RuntimeException("resolved path '{$resolved}' is outside the allow-list");
    }

    private $serverUrl;
    private $logFile = 'logs/error.log';
    /** @var string[] All server-provided log paths (custom first, then preset). */
    private $serverLogPaths = [];
    /** Read at most this much of a log per poll; the rest follows on the next one. */
    private const LOG_READ_LIMIT = 8 * 1024 * 1024;
    /**
     * The last bytes read are compared on the next poll: other bytes mean another file. Enough for the
     * date above a stack trace, as an emptied log may get the very same error again.
     */
    private const LOG_TAIL_BYTES = 4096;
    /** @var array<string,array{offset:int,tail:string,size:int}> Per log path: bytes read, the last of them, size seen last. */
    private $logPositions = [];
    /** @var array<string,array> Incomplete-block carry state per path. */
    private $logCarryByPath = [];
    private $idsPath;
    private $tenantId = null;
    private $targetId = null;
    private $queuePath;
    /** @var bool */
    private $logReadinessInflight = false;
    private $backupManager;
    private $patchApplicator;
    private $queueManager;
    // Cache for exclude_paths (update every 5 minutes)
    private $excludePaths = [];
    private $excludePathsCacheTime = 0;
    private $excludePathsCacheTtl = 300; // 5 minutes
    private $lastReconnectNudgeAt = null;
    // Context upload throttle
    private $contextLastUpload = 0;
    private $contextUploadTtl = 300;
    /** @var array|null OAuth credential bundle (access_token, refresh_token, hmac_secret, ...). */
    private $oauthCreds = null;
    private $oauthCredFile = null;
    private $oauthClientId = 'patcherly-connector-php';
    /**
     * Dashboard approve / rolling_back list poll floor (seconds). Must stay ≥30
     * across PHP/Python/Node — tighter loops burned the Sentry spans quota (Oct 2026).
     */
    private $applyLifecyclePollIntervalSec = 30;
    /** @var int unix timestamp of last approved+rolling_back list poll */
    private $lastApplyLifecyclePollAt = 0;

    /**
     * Per-process set of error_ids for which post-apply steps already succeeded.
     * Mirrors the Python and Node connectors so a retried apply for the same
     * error never restarts twice in a single agent lifetime. Cleared at start.
     *
     * Implemented as a map<string,bool> for O(1) lookup.
     *
     * @var array<string,bool>
     */
    private $postApplySuccessErrorIds = [];

    /** @var array{pending: string[], since: float|null} */

    public function __construct() {
        // Priority: env > default
        $this->serverUrl = patcherly_agent_configured_server_url();
        $this->idsPath = getenv('PATCHERLY_IDS_PATH') ?: 'patcherly_ids.json';
        $this->queuePath = getenv('PATCHERLY_QUEUE_PATH') ?: 'patcherly_queue.jsonl';
        $this->oauthClientId = getenv('PATCHERLY_OAUTH_CLIENT_ID') ?: getenv('PATCHERLY_CLIENT_ID') ?: 'patcherly-connector-php';
        $defaultCredFile = (getenv('HOME') ?: getenv('USERPROFILE') ?: sys_get_temp_dir()) . DIRECTORY_SEPARATOR . '.patcherly' . DIRECTORY_SEPARATOR . 'credentials.json';
        $this->oauthCredFile = getenv('PATCHERLY_CREDENTIAL_FILE') ?: $defaultCredFile;
        if (!file_exists('logs')) { mkdir('logs', 0777, true); }
        if (!file_exists($this->logFile)) { file_put_contents($this->logFile, ""); }
        
        // Initialize backup manager, patch applicator, and queue manager
        $backupRoot = getenv('PATCHERLY_BACKUP_ROOT') ?: '.patcherly_backups';
        require_once __DIR__ . '/backup_manager.php';
        require_once __DIR__ . '/patch_applicator.php';
        require_once __DIR__ . '/queue_manager.php';
        $this->backupManager = new AgentBackupManager($backupRoot);
        $this->patchApplicator = new PatchApplicator();
        $this->queueManager = new QueueManager($this->queuePath);
        
        $this->loadOrDiscoverIds();
        $this->fetchLogPathsFromServer();
        $this->reportDiscoveredLogPaths();
    }

    /**
     * Fetch enabled log paths from GET /api/targets/{target_id}/log-paths/connector.
     * Stores ALL returned paths in $serverLogPaths and picks a primary $logFile:
     * ``DEMO_LOG_PATH`` (if set and readable), else the first server path that
     * exists and is readable, else the first server path (wait for create).
     * Without this, PHP preset order puts ``/var/log/apache2/error.log`` first and
     * local Docker demos that write ``/app/logs/error.log`` never get tailed.
     */
    private function fetchLogPathsFromServer() : void {
        if (!$this->targetId) {
            return;
        }
        try {
            $response = $this->sendSigned('GET', PatcherlyApiPaths::appPath('targets', (string) $this->targetId, 'log-paths', 'connector'));
            if ($response === false) {
                return;
            }
            $j = json_decode($response, true);
            $paths = (is_array($j) && isset($j['log_paths']) && is_array($j['log_paths']))
                ? array_values(array_filter($j['log_paths']))
                : [];
            if ($paths) {
                $this->serverLogPaths = $paths;
                $this->logFile = $this->pickPrimaryLogPath($paths);
                echo 'Using server-provided log paths: ' . implode(', ', $paths) . "\n";
                echo "Primary monitor: {$this->logFile}\n";
            }
        } catch (\Throwable $e) {
            // Silently fail, keep default log file
        }
    }

    /**
     * Choose which path ``monitorLogs`` should tail.
     *
     * @param list<string> $paths
     */
    private function pickPrimaryLogPath(array $paths): string {
        $demo = getenv('DEMO_LOG_PATH');
        if (is_string($demo) && $demo !== '' && is_readable($demo)) {
            return $demo;
        }
        foreach ($paths as $path) {
            if (!is_string($path) || $path === '') {
                continue;
            }
            $abs = (strpos($path, '/') === 0 || preg_match('#^[A-Za-z]:[\\\\/]#', $path))
                ? $path
                : (getcwd() . DIRECTORY_SEPARATOR . ltrim(str_replace(['/', '\\'], DIRECTORY_SEPARATOR, $path), '/\\'));
            if (is_readable($abs)) {
                // Prefer the server-relative form when that is what the API sent
                // (cwd is /app in the demo agent), otherwise the absolute path.
                return is_readable($path) ? $path : $abs;
            }
        }
        return $paths[0];
    }

    /**
     * POST discovered log path metadata (existence/readability) to the API for dashboard display.
     * Reports ALL server-provided paths - no hardcoded fallback lists.
     */
    private function reportDiscoveredLogPaths() : void {
        if (!$this->targetId) {
            return;
        }
        // Use all server-provided paths; fall back to primary logFile if not yet populated
        $paths = $this->serverLogPaths ?: [$this->logFile];
        $candidates = [];
        $seen = [];
        foreach ($paths as $path) {
            if (!$path || in_array($path, $seen, true)) continue;
            $seen[] = $path;
            $abs = (strpos((string)$path, '/') === 0) ? (string)$path : (getcwd() . '/' . ltrim((string)$path, '/'));
            $ex  = file_exists($abs);
            $rd  = $ex && is_readable($abs);
            $candidates[] = ['path' => $path, 'exists' => $ex, 'readable' => $rd, 'source_tier' => 'server'];
        }
        if (count($candidates) === 0) return;
        $payload = ['paths' => array_slice($candidates, 0, 200)];
        try {
            $this->sendSigned('POST', PatcherlyApiPaths::appPath('targets', (string) $this->targetId, 'log-paths', 'discovered'), $payload);
        } catch (\Throwable $e) {
            // Silently fail
        }
    }

    /**
     * Build a direct-API endpoint URL from a registry path (/v1/..., /auth/...).
     */
    private function buildApiEndpoint($path) : string {
        if (is_string($path) && preg_match('#^https?://#i', $path)) {
            return $path;
        }
        $normalized = '/' . ltrim((string) $path, '/');
        return rtrim($this->serverUrl, '/') . $normalized;
    }

    /**
     * Registry connector-status path with version + layout query (HMAC + URL parity).
     */
    private function connectorStatusPathWithVersion(): string {
        $path = PatcherlyApiPaths::NAMED_TARGETS_CONNECTOR_STATUS;
        $params = [];
        if (defined('PATCHERLY_CONNECTOR_VERSION') && PATCHERLY_CONNECTOR_VERSION !== '') {
            $params[] = 'plugin_version=' . rawurlencode((string) PATCHERLY_CONNECTOR_VERSION);
        }
        try {
            $layout = PatcherlySelfUpdate::detectInstallLayout();
            if ($layout !== '') {
                $params[] = 'install_layout=' . rawurlencode($layout);
            }
            $params[] = 'update_signing=' . (PatcherlySelfUpdate::signatureSupported() ? 'ok' : 'unsupported');
            if (PatcherlySelfUpdate::preferAutoUpdateEnv()) {
                $params[] = 'prefer_auto_update=1';
            }
        } catch (\Throwable $e) {
            // Optional — status still works without layout hints
        }
        if ($params === []) {
            return $path;
        }
        $sep = (strpos($path, '?') === false) ? '?' : '&';
        return $path . $sep . implode('&', $params);
    }

    private function discoverApiUrl() : void {
        /**Discover API URL from public config endpoint (skipped when SERVER_URL / PATCHERLY_API_BASE is set).*/
        if (!$this->serverUrl) {
            $this->serverUrl = rtrim(DEFAULT_API_URL, '/');
            return;
        }
        if (patcherly_agent_is_explicit_server_url()) {
            return;
        }
        
        try {
            $url = $this->buildApiEndpoint(PatcherlyApiPaths::NAMED_PUBLIC_CONFIG);
            $response = $this->sendGet($url, []);
            
            if ($response !== false) {
                $data = json_decode($response, true);
                if (is_array($data) && isset($data['api_base_url'])) {
                    $discoveredUrl = $data['api_base_url'];
                    if ($discoveredUrl) {
                        $this->serverUrl = rtrim($discoveredUrl, '/');
                        echo "Discovered API URL: {$this->serverUrl}\n";
                    }
                }
            }
        } catch (\Throwable $e) {
            // Silently fail, use current URL
        }
    }

    /**
     * Split bundled timestamp-prefixed occurrences in one physical log line.
     *
     * @return string[]
     */
    private function splitLogOccurrences(string $text) : array {
        // Preserve leading whitespace for stack-frame continuation detection.
        $text = rtrim($text, "\r\n");
        if (trim($text) === '') {
            return [];
        }
        $parts = preg_split(
            '/(?=\[\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}|\[\d{1,2}-[A-Za-z]{3}-\d{4}\s+\d{2}:\d{2}:\d{2})/',
            $text
        );
        if (!is_array($parts)) {
            return [$text];
        }
        $out = [];
        foreach ($parts as $part) {
            $part = rtrim((string) $part, "\r\n");
            if (trim($part) !== '') {
                $out[] = $part;
            }
        }
        return $out !== [] ? $out : [$text];
    }

    /**
     * Extract multi-line error events (stack traces, PHP Fatal, Node Error, etc.).
     * @param string[] $lines
     * @return string[]
     */
    private function extractErrorEvents(array $lines) : array {
        [$events, $leftover] = patcherly_extract_error_events($lines, false);
        if ($leftover !== []) {
            $events[] = implode('', $leftover);
        }
        return $events;
    }

    private const PROTECTION_MODE_SENTINEL = __DIR__ . '/.protection_mode_until';
    private const SUSPICIOUS_REFUSAL_MSG =
        'Connector refused to apply: server marked this patch as suspicious';

    private function clearExpiredProtectionMode(): void {
        $path = self::PROTECTION_MODE_SENTINEL;
        if (!is_file($path)) {
            return;
        }
        $raw = @file_get_contents($path);
        if ($raw === false) {
            error_log('Patcherly: failed to read protection mode sentinel');
            return;
        }
        $raw = trim($raw);
        if ($raw === '' || strcasecmp($raw, 'indefinite') === 0) {
            return;
        }
        try {
            $expiry = new \DateTimeImmutable($raw);
            if ($expiry <= new \DateTimeImmutable('now', new \DateTimeZone('UTC'))) {
                @unlink($path);
            }
        } catch (\Throwable $e) {
            error_log('Patcherly: failed to evaluate protection mode sentinel: ' . $e->getMessage());
        }
    }

    private function isProtectionModeStandby(): bool {
        $this->clearExpiredProtectionMode();
        $path = self::PROTECTION_MODE_SENTINEL;
        if (!is_file($path)) {
            return false;
        }
        $raw = @file_get_contents($path);
        if ($raw === false) {
            error_log('Patcherly: failed to read protection mode sentinel');
            return true;
        }
        $raw = trim($raw);
        if ($raw === '' || strcasecmp($raw, 'indefinite') === 0) {
            return true;
        }
        try {
            $expiry = new \DateTimeImmutable($raw);
            return $expiry > new \DateTimeImmutable('now', new \DateTimeZone('UTC'));
        } catch (\Throwable $e) {
            error_log('Patcherly: invalid protection mode until in sentinel: ' . $e->getMessage());
            return true;
        }
    }

    private function enterProtectionModeStandby(?string $until): void {
        $value = ($until === null || trim($until) === '') ? 'indefinite' : trim($until);
        if (@file_put_contents(self::PROTECTION_MODE_SENTINEL, $value . "\n") === false) {
            error_log('Patcherly: failed to write protection mode sentinel');
        }
    }

    private function handleProtectionModeHttp(int $statusCode, string $bodyText): bool {
        if ($statusCode !== 423) {
            return false;
        }
        $matched = false;
        $until = null;
        try {
            $data = json_decode($bodyText, true);
            $detail = is_array($data) ? ($data['detail'] ?? null) : null;
            if (is_array($detail) && ($detail['code'] ?? '') === 'target_protection_mode_active') {
                $until = isset($detail['until']) ? (string) $detail['until'] : null;
                $matched = true;
            }
        } catch (\Throwable $e) {
            error_log('Patcherly: failed to parse protection-mode 423 body: ' . $e->getMessage());
            return false;
        }
        if (!$matched) {
            return false;
        }
        $this->enterProtectionModeStandby($until);
        error_log(
            'Patcherly: site silence standby (protection mode or Pause) until ' .
            ($until ?: 'manual release') . '; pausing ingest and fix polling.'
        );
        return true;
    }

    private function postRefusedApplyResult(string $errorId, string $message, string $label = ''): void {
        $applyPayload = [
            'success' => false,
            'fix_path' => $this->logFile,
            'message' => $message,
        ];
        try {
            [$respBody, $status] = $this->sendSignedWithStatus(
                'POST',
                PatcherlyApiPaths::appPath('errors', $errorId, 'fix', 'apply-result'),
                $applyPayload
            );
            if ($status === 409) {
                $detail = '';
                $decoded = is_string($respBody) ? json_decode($respBody, true) : null;
                if (is_array($decoded) && isset($decoded['detail'])) {
                    $detail = (string) $decoded['detail'];
                }
                error_log(
                    "apply-result ({$label}) returned 409 for {$errorId}; " .
                    "server is canonical, not retrying. detail={$detail}"
                );
            } elseif ($status < 200 || $status >= 300) {
                error_log("apply-result ({$label}) failed: HTTP {$status}");
            }
        } catch (\Throwable $e) {
            error_log('apply-result (' . $label . ') failed: ' . $e->getMessage());
        }
    }

    /**
     * Resolve absolute path for tailing; prefer the form the API sent when readable.
     */
    private function resolveMonitorPath(string $path): ?string {
        if ($path === '') {
            return null;
        }
        $abs = (strpos($path, '/') === 0 || preg_match('#^[A-Za-z]:[\\\\/]#', $path))
            ? $path
            : (getcwd() . DIRECTORY_SEPARATOR . ltrim(str_replace(['/', '\\'], DIRECTORY_SEPARATOR, $path), '/\\'));
        if (is_readable($path)) {
            return $path;
        }
        if (is_readable($abs)) {
            return $abs;
        }
        // Keep waiting for create (same as single-file mode).
        return is_readable($path) ? $path : $abs;
    }

    /**
     * Paths to multi-tail this tick (custom-first list from the API, else primary).
     *
     * @return list<string>
     */
    private function monitoredLogPaths(): array {
        $paths = $this->serverLogPaths ?: [$this->logFile];
        $out = [];
        $seen = [];
        foreach ($paths as $path) {
            if (!is_string($path) || $path === '') {
                continue;
            }
            $resolved = $this->resolveMonitorPath($path);
            if ($resolved === null || $resolved === '') {
                continue;
            }
            if (isset($seen[$resolved])) {
                continue;
            }
            $seen[$resolved] = true;
            $out[] = $resolved;
        }
        return $out ?: [$this->logFile];
    }

    /**
     * Complete lines written to $logPath since the last call. Same rules as the Node.js and Python agents.
     *
     * The first look at a log starts at its end: old errors are not sent. A last line that is still
     * being written waits, unless the log did not grow since the last call.
     *
     * @return list<string>
     */
    private function readNewLogLines(string $logPath): array {
        clearstatcache(true, $logPath);
        if (!file_exists($logPath)) {
            // Normal for unused presets. When the log appears, all of it is new.
            $this->logPositions[$logPath] = ['offset' => 0, 'tail' => '', 'size' => 0];
            return [];
        }
        $handle = is_file($logPath) ? @fopen($logPath, 'rb') : false;
        if ($handle === false) {
            error_log("Patcherly: cannot read {$logPath}; skipping iteration");
            return [];
        }
        $size = (int) fstat($handle)['size'];
        $position = $this->logPositions[$logPath] ?? ['offset' => $size, 'tail' => '', 'size' => $size];
        $offset = $position['offset'];
        $tail = $position['tail'];
        if ($size < $offset || ($tail !== '' && stream_get_contents($handle, strlen($tail), $offset - strlen($tail)) !== $tail)) {
            $offset = 0; // truncated, or another file took its place
            unset($this->logCarryByPath[$logPath]);
        }
        $limit = min($size - $offset, self::LOG_READ_LIMIT);
        $data = $limit > 0 ? (string) stream_get_contents($handle, $limit, $offset) : '';
        $end = strrpos($data, "\n");
        $settled = $position['size'] === $size || strlen($data) === self::LOG_READ_LIMIT;
        if ($end !== false || !$settled) {
            $data = $end === false ? '' : substr($data, 0, $end + 1);
        }
        $offset += strlen($data);
        $tailLength = min($offset, self::LOG_TAIL_BYTES);
        $tail = $tailLength > 0 ? (string) stream_get_contents($handle, $tailLength, $offset - $tailLength) : '';
        $this->logPositions[$logPath] = ['offset' => $offset, 'tail' => $tail, 'size' => $size];
        fclose($handle);
        return $data === '' ? [] : preg_split('/(?<=\n)/', $data, -1, PREG_SPLIT_NO_EMPTY);
    }

    /**
     * Poll one log file for new bytes and ingest extracted error events.
     */
    private function pollOneLogPath(string $logPath): void {
        try {
            self::validateLogPath($logPath);
        } catch (\Throwable $e) {
            error_log("Patcherly: skipping invalid log path '{$logPath}': " . $e->getMessage());
            return;
        }
        $expanded = [];
        foreach ($this->readNewLogLines($logPath) as $line) {
            $browserError = PatcherlyBrowserErrors::decode($line);
            if ($browserError !== null) {
                $this->processError($browserError[0], 'browser', $browserError[1]);
                continue;
            }
            foreach ($this->splitLogOccurrences(rtrim($line, "\r\n")) as $occurrence) {
                $expanded[] = $occurrence . "\n";
            }
        }
        $carry = $this->logCarryByPath[$logPath] ?? ['pending' => [], 'since' => null];
        [$events, $carry] = patcherly_ingest_log_lines_with_carry($carry, $expanded);
        $this->logCarryByPath[$logPath] = $carry;
        foreach ($events as $event) {
            if (trim($event) !== '') {
                echo "Error detected ({$logPath}): " . substr(trim($event), 0, 100) . "...\n";
                $this->processError($event);
            }
        }
    }

    public function monitorLogs() {
        // Try to discover API URL (non-blocking, uses current/default if fails)
        $this->discoverApiUrl();

        $paths = $this->monitoredLogPaths();
        echo 'Starting log monitoring on ' . implode(', ', $paths) . "...\n";
        $this->collectAndUploadContext(true);
        // Exclude paths + log_readiness_pending — do not wait for first ingest.
        $this->updateExcludePaths();
        $refreshCounter = 0;
        $idDiscoveryCounter = 0;
        while (true) {
            $this->clearExpiredProtectionMode();
            if (!$this->isProtectionModeStandby()) {
                clearstatcache();
                foreach ($this->monitoredLogPaths() as $logPath) {
                    $this->pollOneLogPath($logPath);
                }
            }
            $this->drainQueue();

            // Approve + rolling_back discovery — capped at 30s (not every 5s log tick).
            // One combined list GET (status=approved,applying,rolling_back).
            $now = time();
            if (($now - $this->lastApplyLifecyclePollAt) >= $this->applyLifecyclePollIntervalSec) {
                $this->lastApplyLifecyclePollAt = $now;
                try {
                    $this->processApplyLifecyclePoll();
                } catch (\Throwable $e) {
                    error_log('Patcherly: processApplyLifecyclePoll raised: ' . $e->getMessage());
                }
            }

            // Connector-status refresh (exclude paths + readiness) — TTL-gated inside.
            $this->updateExcludePaths();

            // Refresh IDs, log paths, and API URL every 5 minutes (300s / 5s sleep = 60 iterations)
            $refreshCounter++;
            if ($refreshCounter >= 60) {
                $this->loadOrDiscoverIds();
                $this->fetchLogPathsFromServer();
                $this->reportDiscoveredLogPaths();
                $refreshCounter = 0;
            }
            
            // Aggressively retry ID discovery if IDs are missing (every 30 seconds = 6 iterations)
            // This ensures we connect as soon as the API comes back up
            if (!$this->tenantId || !$this->targetId) {
                $idDiscoveryCounter++;
                if ($idDiscoveryCounter >= 6) {
                    $this->loadOrDiscoverIds();
                    $idDiscoveryCounter = 0;
                }
            } else {
                $idDiscoveryCounter = 0; // Reset counter if we have IDs
            }
            
            sleep(5);
        }
    }

    private function collectAndUploadContext(bool $force = false) : void {
        if (!$this->ensureFreshOAuth()) return;
        $now = time();
        if (!$force && $now - $this->contextLastUpload < $this->contextUploadTtl) return;
        try {
            require_once __DIR__ . '/context_consent.php';
            require_once __DIR__ . '/context_collector.php';

            [$tier] = patcherly_get_context_consent();
            if ($tier === 'off') {
                error_log('[patcherly] Context upload skipped (consent=off)');
                $this->contextLastUpload = $now;
                return;
            }

            $collector  = new Patcherly_PHPContextCollector();
            $contextData = ($tier === 'full') ? $collector->collect_all() : $collector->collect_minimal();
            $contextData['context_mode']                 = $tier;
            $contextData['patcherly_connector_version']  = PATCHERLY_CONNECTOR_VERSION;

            $server  = is_array($contextData['server'] ?? null) ? $contextData['server'] : [];
            $payload = [
                'context_type'   => 'php',
                'context_data'   => $contextData,
                'server_context' => [
                    'platform' => $server['os'] ?? PHP_OS,
                    'runtime'  => 'php',
                ],
            ];
            [, $statusCode] = $this->sendSignedWithStatus('POST', PatcherlyApiPaths::NAMED_CONTEXT_UPLOAD, $payload);
            if ($statusCode === 413) {
                error_log('[patcherly] Context upload rejected (413 payload too large); try minimal consent');
                return;
            }
            if ($statusCode >= 200 && $statusCode < 300) {
                $this->contextLastUpload = $now;
            }
        } catch (\Throwable $e) {
            // Non-critical - soft-fail, never crash agent
            error_log('[patcherly] Context upload skipped: ' . $e->getMessage());
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Post-apply manifest support (C1)
    //
    // Mirrors `_get_post_apply_connector_json` / `_run_post_apply_steps` /
    // `_maybe_run_post_apply` in connectors/python/patcherly_agent.py. PHP uses
    // proc_open with an argv array (PHP 7.4+) so we never invoke a shell, and
    // a hardcoded shell-token denylist rejects metacharacter abuse before exec.
    // ─────────────────────────────────────────────────────────────────────────

    /**
     * Fetch post-apply manifest JSON for the current target.
     * Request is OAuth+HMAC signed; response is plain JSON (API does not sign
     * post-apply-config/connector - unlike GET /fix). Returns null on transport
     * failure so callers omit `post_apply`.
     */
    private function getPostApplyConnectorJson() {
        if (!$this->targetId) return null;
        $tid = trim((string)$this->targetId);
        $path = PatcherlyApiPaths::appPath('targets', (string) $tid, 'post-apply-config', 'connector');
        $url = $this->buildApiEndpoint($path);
        $headers = $this->buildAuthHeaders('GET', $path, '');
        if (!isset($headers['Authorization'])) {
            return null;  // not authenticated; same as Python ensure_fresh_oauth fail
        }
        $respHeaders = [];
        $statusCode = 0;
        $body = $this->sendGet($url, $headers, $respHeaders, $statusCode);
        if ($body === false || $statusCode < 200 || $statusCode >= 300) {
            error_log('[patcherly] post-apply config fetch failed: status=' . $statusCode);
            return null;
        }
        $decoded = json_decode($body, true);
        if (!is_array($decoded)) return null;
        return $decoded;
    }

    /**
     * Tokenize a shell-style command string into an argv array WITHOUT invoking
     * a shell. Supports single- and double-quoted arguments and simple
     * whitespace separation. Backslash escapes are honored only inside double
     * quotes (\\, \", \$, \`).
     *
     * Returns null if tokenization is ambiguous (unbalanced quotes) so the
     * caller can refuse to execute rather than guess at intent.
     *
     * @return string[]|null
     */
    private function tokenizeCommand(string $cmd) : ?array {
        $argv = [];
        $cur = '';
        $inSingle = false;
        $inDouble = false;
        $hasToken = false;
        $len = strlen($cmd);
        for ($i = 0; $i < $len; $i++) {
            $c = $cmd[$i];
            if ($inSingle) {
                if ($c === "'") { $inSingle = false; }
                else { $cur .= $c; }
                continue;
            }
            if ($inDouble) {
                if ($c === '"') { $inDouble = false; }
                elseif ($c === '\\' && $i + 1 < $len && strpos('\\"$`', $cmd[$i + 1]) !== false) {
                    $cur .= $cmd[$i + 1];
                    $i++;
                } else {
                    $cur .= $c;
                }
                continue;
            }
            if ($c === "'") { $inSingle = true; $hasToken = true; continue; }
            if ($c === '"') { $inDouble = true; $hasToken = true; continue; }
            if (ctype_space($c)) {
                if ($hasToken) { $argv[] = $cur; $cur = ''; $hasToken = false; }
                continue;
            }
            $cur .= $c;
            $hasToken = true;
        }
        if ($inSingle || $inDouble) return null;
        if ($hasToken) $argv[] = $cur;
        return $argv;
    }

    /**
     * Minimal YAML-subset parser for the post-apply manifest shape:
     *
     *   working_directory: /app
     *   dry_run: false
     *   when: on_fix_success_if_restart_required
     *   steps:
     *     - name: restart
     *       run: systemctl restart php-fpm
     *       timeout_seconds: 30
     *       ignore_failure: false
     *
     * Tries the PECL ``yaml`` extension first (``yaml_parse``); falls back to
     * the built-in parser if absent so connectors can run on shared hosts
     * without ext-yaml. Returns null on parse error.
     *
     * @return array|null
     */
    private function parseManifestYaml(string $raw) : ?array {
        $raw = (string)$raw;
        if (trim($raw) === '') return null;
        if (function_exists('yaml_parse')) {
            try {
                $parsed = @yaml_parse($raw);
                if (is_array($parsed)) return $parsed;
            } catch (\Throwable $e) {
                // fall through to built-in parser
            }
        }
        $out = ['steps' => []];
        $lines = preg_split('/\r?\n/', $raw);
        $i = 0;
        $stepsContext = false;
        $currentStep = null;
        $stepIndent = 0;
        $flush = function () use (&$out, &$currentStep) {
            if ($currentStep !== null) {
                $out['steps'][] = $currentStep;
                $currentStep = null;
            }
        };
        while ($i < count($lines)) {
            $raw_line = $lines[$i];
            $i++;
            // strip inline comments only if outside quotes (best-effort)
            $line = preg_replace('/(?<![\\\\])#.*$/', '', $raw_line);
            if (trim((string)$line) === '') continue;
            $indent = strlen($line) - strlen(ltrim($line));
            $trimmed = trim($line);

            // Top-level scalar key
            if ($indent === 0 && preg_match('/^([a-z_]+)\s*:\s*(.*)$/i', $trimmed, $m)) {
                $flush();
                $key = strtolower($m[1]);
                $val = trim($m[2]);
                if ($key === 'steps') {
                    $stepsContext = true;
                    continue;
                }
                $stepsContext = false;
                if ($val === '') continue;
                $out[$key] = $this->coerceYamlScalar($val);
                continue;
            }

            if (!$stepsContext) continue;

            // List item ("- name: ...") starts a new step
            if (preg_match('/^-\s*(.*)$/', $trimmed, $m)) {
                $flush();
                $currentStep = [];
                $stepIndent = $indent + 2;  // mappings under "- " expected at this indent
                $rest = trim($m[1]);
                if ($rest !== '' && preg_match('/^([a-z_]+)\s*:\s*(.*)$/i', $rest, $mm)) {
                    $currentStep[strtolower($mm[1])] = $this->coerceYamlScalar(trim($mm[2]));
                }
                continue;
            }

            // Step continuation field
            if ($currentStep !== null && preg_match('/^([a-z_]+)\s*:\s*(.*)$/i', $trimmed, $m)) {
                $currentStep[strtolower($m[1])] = $this->coerceYamlScalar(trim($m[2]));
                continue;
            }
        }
        $flush();
        return $out;
    }

    /** Coerce a YAML scalar text to bool / int / string. */
    private function coerceYamlScalar(string $val) {
        $stripped = $val;
        if ((strlen($stripped) >= 2)
            && (($stripped[0] === '"' && substr($stripped, -1) === '"')
                || ($stripped[0] === "'" && substr($stripped, -1) === "'"))) {
            return substr($stripped, 1, -1);
        }
        $low = strtolower($stripped);
        if ($low === 'true' || $low === 'yes' || $low === 'on') return true;
        if ($low === 'false' || $low === 'no' || $low === 'off') return false;
        if ($low === 'null' || $low === '~' || $low === '') return null;
        if (preg_match('/^-?\d+$/', $stripped)) return (int)$stripped;
        return $stripped;
    }

    private function resolvePostApplyAllowedBinaries($fromApi) : array {
        $floor = [
            'php', 'php.exe', 'node', 'node.exe', 'npm', 'npm.cmd', 'npx', 'npx.cmd',
            'yarn', 'yarn.cmd', 'python', 'python3', 'python.exe', 'py', 'py.exe',
            'pip', 'pip3', 'pytest', 'composer', 'phpunit', 'pest', 'make', 'cargo', 'go',
            'pm2', 'systemctl', 'supervisorctl',
        ];
        if (is_array($fromApi) && count($fromApi) > 0) {
            $cleaned = [];
            foreach ($fromApi as $x) {
                $s = strtolower(trim((string)$x));
                if ($s !== '') $cleaned[$s] = true;
            }
            if ($cleaned) return array_keys($cleaned);
        }
        return $floor;
    }

    /**
     * Exact allowlist match, plus versioned interpreters (php8.3, python3.12).
     * Debian/Ubuntu ship PHP_BINARY as /usr/bin/php8.3; basename must still pass.
     */
    private function isPostApplyBinaryAllowed(string $binBase, array $allowedBins) : bool {
        if (isset($allowedBins[$binBase])) {
            return true;
        }
        if (preg_match('/^(php)(\d+(?:\.\d+)*)(\.exe)?$/', $binBase, $m)) {
            $plain = $m[1] . ($m[3] ?? '');
            return isset($allowedBins[$plain]) || isset($allowedBins[$m[1]]);
        }
        if (preg_match('/^(python)(\d+(?:\.\d+)*)(\.exe)?$/', $binBase, $m)) {
            $plain = $m[1] . ($m[3] ?? '');
            return isset($allowedBins[$plain])
                || isset($allowedBins[$m[1]])
                || isset($allowedBins['python3']);
        }
        return false;
    }

    /**
     * Execute manifest steps; returns telemetry dict matching the Python and
     * Node connectors. Honors `dry_run` and `ignore_failure`. Each step is run
     * via proc_open with an argv array (no shell), and any shell metacharacters
     * in a string-form `run:` are rejected as `unsafe_shell_tokens` before
     * tokenization. Array and string forms both enforce the binary allowlist.
     */
    private function runPostApplySteps(array $manifest, bool $dryRun, $allowedBinariesFromApi = null) : array {
        $stepsIn = isset($manifest['steps']) && is_array($manifest['steps']) ? $manifest['steps'] : [];
        $wd = $manifest['working_directory'] ?? null;
        $rootCwd = $wd ? @realpath((string)$wd) : getcwd();
        if (!$rootCwd) $rootCwd = getcwd();
        $manifestDry = !empty($manifest['dry_run']);
        $effectiveDry = $dryRun || $manifestDry;
        $allowedBins = array_fill_keys($this->resolvePostApplyAllowedBinaries($allowedBinariesFromApi), true);

        $logs = [];
        $stepResults = [];

        foreach ($stepsIn as $i => $rawStep) {
            $step = is_array($rawStep) ? $rawStep : [];
            $name = (string)($step['name'] ?? ('step_' . ($i + 1)));
            $rawRun = $step['run'] ?? '';
            $cmd = is_array($rawRun) ? '' : trim((string)$rawRun);
            $timeoutS = max(1, (int)($step['timeout_seconds'] ?? 120));
            $ignoreFailure = !empty($step['ignore_failure']);

            if (!is_array($rawRun) && $cmd === '') {
                $stepResults[] = ['name' => $name, 'ok' => false, 'rc' => -1, 'error' => 'empty_run'];
                if (!$ignoreFailure) {
                    return [
                        'failed' => true, 'ran' => true, 'dry_run' => $effectiveDry,
                        'steps' => $stepResults, 'message' => "empty command in {$name}",
                    ];
                }
                continue;
            }

            if ($effectiveDry) {
                $logs[] = "[DRY-RUN] would execute ({$name}): " . ($cmd !== '' ? $cmd : implode(' ', array_map('strval', (array)$rawRun)));
                $stepResults[] = ['name' => $name, 'ok' => true, 'rc' => 0, 'dry_run' => true];
                continue;
            }

            try {
                // String-form: denylist on raw command. Array-form: skip denylist
                // (`;` inside `php -r '…;…'` is data). Binary allowlist always.
                if (is_array($rawRun)) {
                    $argv = array_values(array_filter(array_map(
                        function ($p) { return (string)$p; },
                        $rawRun
                    ), function ($p) { return trim($p) !== ''; }));
                } else {
                    $denylist = ['&&', '||', '|', ';', '`', '$(', '>', '<'];
                    foreach ($denylist as $tok) {
                        if (strpos($cmd, $tok) !== false) {
                            $stepResults[] = ['name' => $name, 'ok' => false, 'rc' => -4, 'error' => 'unsafe_shell_tokens'];
                            if (!$ignoreFailure) {
                                return [
                                    'failed' => true, 'ran' => true, 'dry_run' => false,
                                    'steps' => $stepResults, 'message' => "unsafe_command:{$name}",
                                    'log' => substr(implode("\n", $logs), -8000),
                                ];
                            }
                            continue 2;
                        }
                    }
                    $argv = $this->tokenizeCommand($cmd);
                    if ($argv === null) {
                        $stepResults[] = ['name' => $name, 'ok' => false, 'rc' => -5, 'error' => 'unbalanced_quotes'];
                        if (!$ignoreFailure) {
                            return [
                                'failed' => true, 'ran' => true, 'dry_run' => false,
                                'steps' => $stepResults, 'message' => "unsafe_command:{$name}",
                                'log' => substr(implode("\n", $logs), -8000),
                            ];
                        }
                        continue;
                    }
                }

                if (!$argv) {
                    $stepResults[] = ['name' => $name, 'ok' => false, 'rc' => -1, 'error' => 'empty_run'];
                    if (!$ignoreFailure) {
                        return [
                            'failed' => true, 'ran' => true, 'dry_run' => false,
                            'steps' => $stepResults, 'message' => "empty command in {$name}",
                        ];
                    }
                    continue;
                }

                $binBase = strtolower(basename((string)$argv[0]));
                if (!$this->isPostApplyBinaryAllowed($binBase, $allowedBins)) {
                    $stepResults[] = ['name' => $name, 'ok' => false, 'rc' => -6, 'error' => 'binary_not_allowed'];
                    if (!$ignoreFailure) {
                        return [
                            'failed' => true, 'ran' => true, 'dry_run' => false,
                            'steps' => $stepResults, 'message' => "binary_not_allowed:{$name}:{$binBase}",
                            'log' => substr(implode("\n", $logs), -8000),
                        ];
                    }
                    continue;
                }

                $result = $this->execArgvWithTimeout($argv, $rootCwd, $timeoutS);
                $rc = $result['rc'];
                $ok = ($rc === 0);
                if (!empty($result['stdout'])) $logs[] = substr($result['stdout'], 0, 4000);
                if (!empty($result['stderr'])) $logs[] = substr($result['stderr'], 0, 4000);

                if ($result['timed_out']) {
                    $stepResults[] = ['name' => $name, 'ok' => false, 'rc' => -2, 'error' => 'timeout'];
                    if (!$ignoreFailure) {
                        return [
                            'failed' => true, 'ran' => true, 'dry_run' => false,
                            'steps' => $stepResults, 'message' => "step_timeout:{$name}",
                            'log' => substr(implode("\n", $logs), -8000),
                        ];
                    }
                    continue;
                }

                $stepResults[] = ['name' => $name, 'ok' => $ok, 'rc' => $rc];
                if (!$ok && !$ignoreFailure) {
                    return [
                        'failed' => true, 'ran' => true, 'dry_run' => false,
                        'steps' => $stepResults, 'message' => "step_failed:{$name}:rc={$rc}",
                        'log' => substr(implode("\n", $logs), -8000),
                    ];
                }
            } catch (\Throwable $e) {
                $stepResults[] = ['name' => $name, 'ok' => false, 'rc' => -3, 'error' => $e->getMessage()];
                if (!$ignoreFailure) {
                    return [
                        'failed' => true, 'ran' => true, 'dry_run' => false,
                        'steps' => $stepResults, 'message' => "step_error:{$name}:" . $e->getMessage(),
                        'log' => substr(implode("\n", $logs), -8000),
                    ];
                }
            }
        }

        return [
            'failed' => false, 'ran' => true, 'dry_run' => $effectiveDry,
            'steps' => $stepResults, 'log' => substr(implode("\n", $logs), -8000),
        ];
    }

    /**
     * Run an argv array with proc_open (no shell) and a wall-clock timeout.
     * Returns ['rc', 'stdout', 'stderr', 'timed_out'].
     *
     * proc_open accepts an array<int,string> as the first argument since PHP
     * 7.4 - under that signature PHP does NOT invoke /bin/sh, so shell
     * metacharacters in tokens are inert.
     */
    private function execArgvWithTimeout(array $argv, string $cwd, int $timeoutS) : array {
        $descriptors = [
            0 => ['pipe', 'r'],
            1 => ['pipe', 'w'],
            2 => ['pipe', 'w'],
        ];
        $env = $this->buildPostApplyChildEnv();
        // Older PHP (<7.4) cannot take an array - degrade gracefully by
        // refusing to exec rather than dropping to shell mode.
        if (PHP_VERSION_ID < 70400) {
            return ['rc' => -3, 'stdout' => '', 'stderr' => 'php_version_below_7_4_unsupported', 'timed_out' => false];
        }
        // FP (semgrep): proc_open with argv array - no shell invocation (PHP 7.4+).
        // nosemgrep: php.lang.security.exec-use.exec-use
        $proc = @proc_open($argv, $descriptors, $pipes, $cwd, $env);
        if (!is_resource($proc)) {
            return ['rc' => -3, 'stdout' => '', 'stderr' => 'proc_open_failed', 'timed_out' => false];
        }
        fclose($pipes[0]);
        stream_set_blocking($pipes[1], false);
        stream_set_blocking($pipes[2], false);
        $stdout = '';
        $stderr = '';
        $start = microtime(true);
        $timedOut = false;
        $maxBytes = 4 * 1024 * 1024;
        // Prefer exitcode from the first proc_get_status() that sees the process
        // stop - later proc_close() often returns -1 after PHP has already reaped.
        $exitCode = null;
        while (true) {
            $status = proc_get_status($proc);
            $chunkOut = stream_get_contents($pipes[1]);
            $chunkErr = stream_get_contents($pipes[2]);
            if ($chunkOut !== false) $stdout .= $chunkOut;
            if ($chunkErr !== false) $stderr .= $chunkErr;
            if (strlen($stdout) > $maxBytes) $stdout = substr($stdout, 0, $maxBytes);
            if (strlen($stderr) > $maxBytes) $stderr = substr($stderr, 0, $maxBytes);
            if (!$status['running']) {
                if (array_key_exists('exitcode', $status) && (int)$status['exitcode'] !== -1) {
                    $exitCode = (int)$status['exitcode'];
                }
                break;
            }
            if ((microtime(true) - $start) >= $timeoutS) {
                $timedOut = true;
                @proc_terminate($proc, 15);  // SIGTERM
                usleep(200000);  // grace
                $st2 = proc_get_status($proc);
                if ($st2['running']) {
                    @proc_terminate($proc, 9);  // SIGKILL
                } elseif (array_key_exists('exitcode', $st2) && (int)$st2['exitcode'] !== -1) {
                    $exitCode = (int)$st2['exitcode'];
                }
                break;
            }
            usleep(50000);
        }
        // Drain remaining output after termination.
        $chunkOut = stream_get_contents($pipes[1]);
        $chunkErr = stream_get_contents($pipes[2]);
        if ($chunkOut !== false) $stdout .= $chunkOut;
        if ($chunkErr !== false) $stderr .= $chunkErr;
        fclose($pipes[1]);
        fclose($pipes[2]);
        $rc = proc_close($proc);
        if ($exitCode !== null) {
            $rc = $exitCode;
        }
        if ($timedOut) $rc = -2;
        return [
            'rc' => (int)$rc,
            'stdout' => $stdout,
            'stderr' => $stderr,
            'timed_out' => $timedOut,
        ];
    }

    /**
     * After a successful apply_fix: optionally run the post-apply manifest.
     *
     * Returns:
     *   - null if the server didn't respond / HMAC failed (caller omits the
     *     `post_apply` field from apply-result for forward compatibility).
     *   - dict with `ran=false` + `skipped_reason` when the manifest decided
     *     to skip.
     *   - dict with telemetry when steps actually ran.
     *
     * @return array|null
     */
    private function maybeRunPostApply(string $errorId, array $fixJson) {
        $envDryRaw = strtolower((string)getenv('PATCHERLY_POST_APPLY_DRY_RUN'));
        $envDry = in_array($envDryRaw, ['1', 'true', 'yes', 'on'], true);

        $cfg = $this->getPostApplyConnectorJson();
        if ($cfg === null) return null;

        if (empty($cfg['enabled'])) {
            return [
                'ran' => false,
                'skipped_reason' => 'not_enabled',
                'reason' => $cfg['reason'] ?? null,
            ];
        }
        if (isset($cfg['restart_allowed']) && $cfg['restart_allowed'] === false) {
            return ['ran' => false, 'skipped_reason' => 'rate_limit'];
        }

        $eid = trim($errorId);
        if (isset($this->postApplySuccessErrorIds[$eid])) {
            return [
                'ran' => false,
                'skipped_reason' => 'already_restarted_for_error',
                'message' => 'already_restarted_for_error',
            ];
        }

        $rawYaml = $cfg['manifest_yaml'] ?? null;
        if (!$rawYaml || trim((string)$rawYaml) === '') {
            return ['ran' => false, 'skipped_reason' => 'no_manifest'];
        }
        $rawYaml = (string)$rawYaml;

        $expectedSha = strtolower(trim((string)($cfg['content_sha256'] ?? '')));
        if ($expectedSha !== '') {
            $actual = hash('sha256', $rawYaml);
            if ($actual !== $expectedSha) {
                error_log('[patcherly] post-apply manifest content_sha256 mismatch - refusing to run steps');
                return ['failed' => true, 'ran' => false, 'message' => 'content_sha256_mismatch'];
            }
        }

        $manifest = $this->parseManifestYaml($rawYaml);
        if (!is_array($manifest)) {
            return ['failed' => true, 'ran' => false, 'message' => 'manifest_parse_failed'];
        }

        $when = trim((string)($manifest['when'] ?? 'on_fix_success_if_restart_required'));
        $restartRequired = $fixJson['restart_required'] ?? null;
        if ($when === 'on_fix_success_if_restart_required' && $restartRequired === false) {
            return ['ran' => false, 'skipped_reason' => 'restart_not_required'];
        }

        $telemetry = $this->runPostApplySteps(
            $manifest,
            $envDry,
            (isset($cfg['allowed_binaries']) && is_array($cfg['allowed_binaries'])) ? $cfg['allowed_binaries'] : null
        );
        $telemetry['error_id'] = $errorId;
        if (empty($telemetry['failed']) && ($telemetry['ran'] ?? true) !== false) {
            $this->postApplySuccessErrorIds[$eid] = true;
        }
        return $telemetry;
    }

    /**
     * Detect a Composer-installed test runner under the agent's working
     * directory. Returns a [argv[], framework] pair or null if none found.
     *
     * We invoke the resolved binary via the current PHP_BINARY rather than
     * relying on a shebang so the path works on Windows hosts where
     * vendor/bin/phpunit is a `.bat` shim, and so we never accidentally
     * shell out. This mirrors the patcherly_agent.py pattern of
     * `[sys.executable, '-m', 'pytest']` and patcherly_agent.js's argv-form
     * `execFile('npm', ['test'])` - both rely on a known interpreter and
     * never go through /bin/sh.
     */
    private function detectPhpTestRunner() {
        $cwd = getcwd();
        if ($cwd === false) return null;
        $sep = DIRECTORY_SEPARATOR;
        $candidates = [
            ['vendor' . $sep . 'bin' . $sep . 'phpunit', 'phpunit'],
            ['vendor' . $sep . 'bin' . $sep . 'pest', 'pest'],
        ];
        foreach ($candidates as [$rel, $framework]) {
            $abs = $cwd . $sep . $rel;
            if (is_file($abs)) {
                return [[PHP_BINARY, $abs], $framework];
            }
        }
        return null;
    }

    /**
     * Build the test-result payload after the apply step. Tries to invoke
     * vendor/bin/phpunit (or vendor/bin/pest) so PHP matches the
     * Python (`pytest`) and Node.js (`npm test`) post-apply behaviour
     * advertised in help/connectors/overview.md. Falls back to a
     * synthetic `connector_smoke` row when no runner is installed or the
     * exec primitive fails.
     *
     * Pure helper exposed for unit tests in
     * connectors/php/tests/post_apply_steps_test.php - does NOT do any
     * network I/O. The networked POST happens in runTestsAndReport().
     *
     * @return array Payload ready for POST to /v1/errors/{id}/test/results.
     */
    private function buildTestResultsPayload(string $errorId, bool $applySuccess) : array {
        $detected = $this->detectPhpTestRunner();
        if ($detected === null) {
            // No vendor/bin/phpunit or vendor/bin/pest on disk - mirror the
            // Node connector's behaviour when package.json has no test
            // script, so the dashboard can show "skipped" rather than a
            // misleading "passed".
            return [
                'error_id' => $errorId,
                'total_tests' => 1,
                'passed' => 0,
                'failed' => 0,
                'skipped' => 1,
                'execution_time' => 0,
                'results' => [[
                    'test_name' => 'phpunit_run',
                    'status' => 'skipped',
                    'duration' => 0,
                    'message' => 'vendor/bin/phpunit (or vendor/bin/pest) not found; tests not run',
                ]],
                'framework' => 'phpunit',
                'language' => 'php',
                'executed_by' => 'agent',
            ];
        }

        [$argv, $framework] = $detected;
        $cwd = getcwd();
        try {
            $start = microtime(true);
            $result = $this->execArgvWithTimeout($argv, $cwd ?: '.', 120);
            $elapsed = max(0.0, microtime(true) - $start);
            $rc = (int)($result['rc'] ?? -3);
            $timedOut = !empty($result['timed_out']);
            if ($rc === 0 && !$timedOut) {
                return [
                    'error_id' => $errorId,
                    'total_tests' => 1,
                    'passed' => 1,
                    'failed' => 0,
                    'skipped' => 0,
                    'execution_time' => $elapsed,
                    'results' => [[
                        'test_name' => $framework . '_run',
                        'status' => 'passed',
                        'duration' => $elapsed,
                        'message' => $framework . ' completed',
                    ]],
                    'framework' => $framework,
                    'language' => 'php',
                    'executed_by' => 'agent',
                ];
            }
            $tail = (string)($result['stderr'] ?? '');
            if ($tail === '') $tail = (string)($result['stdout'] ?? '');
            if ($tail === '') $tail = $timedOut ? 'timeout' : ('rc=' . $rc);
            return [
                'error_id' => $errorId,
                'total_tests' => 1,
                'passed' => 0,
                'failed' => 1,
                'skipped' => 0,
                'execution_time' => $elapsed,
                'results' => [[
                    'test_name' => $framework . '_run',
                    'status' => 'failed',
                    'duration' => $elapsed,
                    'error' => substr($tail, 0, 500),
                ]],
                'framework' => $framework,
                'language' => 'php',
                'executed_by' => 'agent',
            ];
        } catch (\Throwable $e) {
            // execArgvWithTimeout is defensive but PHP_BINARY could be
            // unavailable (e.g. embedded SAPI) - fall back to the synthetic
            // smoke row so the dashboard still gets something.
            return [
                'error_id' => $errorId,
                'total_tests' => 1,
                'passed' => $applySuccess ? 1 : 0,
                'failed' => $applySuccess ? 0 : 1,
                'skipped' => 0,
                'execution_time' => 0,
                'results' => [[
                    'test_name' => 'connector_smoke',
                    'status' => $applySuccess ? 'passed' : 'failed',
                    'duration' => 0,
                    'message' => $applySuccess ? 'Apply success' : 'Apply failed or rolled back',
                ]],
                'framework' => 'connector_smoke',
                'language' => 'php',
                'executed_by' => 'agent',
            ];
        }
    }

    private function runTestsAndReport(string $errorId, bool $applySuccess) : void {
        try {
            $payload = $this->buildTestResultsPayload($errorId, $applySuccess);
            $r = $this->sendSigned('POST', PatcherlyApiPaths::appPath('errors', (string) $errorId, 'test', 'results'), $payload);
            if ($r !== false && is_string($r)) {
                $dec = @json_decode($r, true);
                if (isset($dec['detail']) && strpos((string)$dec['detail'], 'entitlement') !== false) {
                    return; // 402 entitlement not enabled
                }
            }
        } catch (\Throwable $e) {
            echo "Run tests and report failed: " . $e->getMessage() . "\n";
        }
    }

    /**
     * @param string   $source     log_monitor, or browser for a JavaScript error reported by a page (see browser_errors.php)
     * @param int|null $occurredAt When a browser reported it, so the API does not take it for an error that came back after a fix
     */
    public function processError($errorContext, string $source = 'log_monitor', ?int $occurredAt = null) {
        echo "Processing error: $errorContext\n";
        
        if ($this->isProtectionModeStandby()) {
            echo "Site silence standby active (protection mode or Pause); skipping ingest/fix for this error.\n";
            return;
        }

        $this->loadOrDiscoverIds();
        $this->collectAndUploadContext();

        // Require OAuth credentials before making any API calls
        if (!$this->ensureFreshOAuth()) {
            echo "OAuth credentials not available. Run `patcherly login` to authenticate.\n";
            return;
        }

        // Update exclude_paths if cache is stale
        $this->updateExcludePaths();
        
        // PRIMARY FILTERING: require extractable source path; skip excluded paths
        $filePath = $this->extractFilePath($errorContext);
        if (!$filePath) {
            return; // Not ingestable - no file to back up or patch
        }
        if ($this->isPathExcluded($filePath)) {
            echo "Error from excluded path skipped: $filePath\n";
            return; // Skip ingestion entirely - don't send to server
        }
        if ($source === 'browser') {
            $real = realpath($filePath);
            if (substr($filePath, -3) !== '.js' || $real === false || !patcherly_shared_file_context_path_allowed($real)) {
                echo "Browser error skipped, not a script of this site: $filePath\n";
                return;
            }
        }

        // ingest -> analyze -> get fix (include code_language/code_framework for AI template selection)
        require_once __DIR__ . '/sanitizer.php';
        $logLine = is_string($errorContext) ? $errorContext : (string) $errorContext;
        $logLine = \Patcherly\Connector\Sanitizer::sanitizeLogLineForIngest($logLine);
        if (patcherly_shared_should_skip_log_line_for_ingest($logLine)) {
            echo "Non-error log noise skipped.\n";
            return;
        }
        $severityFields = patcherly_shared_build_ingest_severity_fields($logLine);
        $payload = [
            'log_line' => $logLine,
            'error_type' => $severityFields['error_type'],
            'severity' => $severityFields['severity'],
            'source' => $source,
            'capture_source' => $source,
        ];
        if ($this->tenantId && $this->targetId) {
            $payload['tenant_id'] = (string)$this->tenantId;
            $payload['target_id'] = (string)$this->targetId;
        }
        $payload['code_language'] = $source === 'browser' ? 'javascript' : 'php';
        $fw = $source === 'browser' ? null : $this->detectFrameworkForIngest(is_string($filePath) ? $filePath : null);
        if ($fw !== null) {
            $payload['code_framework'] = $fw;
        }
        if ($occurredAt !== null) {
            $payload['occurred_at'] = gmdate('Y-m-d\TH:i:s\Z', $occurredAt);
        }
        $payload = patcherly_shared_enrich_ingest_payload_with_file_context(
            $payload,
            $logLine,
            $source,
            $filePath
        );
        [$r1Body, $r1Code] = $this->sendSignedWithStatus('POST', PatcherlyApiPaths::NAMED_ERRORS_INGEST, $payload);
        if ($r1Body === false && $r1Code === 0) {
            // Network error, enqueue for later
            $this->enqueue($payload);
            echo "Network issue: enqueued ingest for retry.\n";
            return;
        }
        if ($this->handleProtectionModeHttp((int) $r1Code, is_string($r1Body) ? $r1Body : '')) {
            return;
        }
        if ($r1Code === 409) {
            // Already processed idempotency key
            $item = ['id' => null];
        } elseif ($r1Code >= 200 && $r1Code < 300) {
            $item = is_string($r1Body) ? json_decode($r1Body, true) : [];
        } else {
            $item = is_string($r1Body) ? json_decode($r1Body, true) : [];
            if (!is_array($item)) {
                $item = [];
            }
            if ($r1Code === 429 || (isset($item['detail']) && stripos((string) $item['detail'], 'rate limit') !== false)) {
                $this->enqueue($payload);
                echo "Rate limited: enqueued ingest for retry.\n";
                return;
            }
            echo "Ingest failed: HTTP {$r1Code}\n";
            return;
        }
        if (!is_array($item)) {
            $item = [];
        }
        $id = $item['id'] ?? null;
        if (!$id) {
            // 429 rate limit: enqueue for retry (same as network error)
            if (isset($item['detail']) && stripos((string)$item['detail'], 'rate limit') !== false) {
                $this->enqueue($payload);
                echo "Rate limited: enqueued ingest for retry.\n";
                return;
            }
            echo "No id returned.\n";
            return;
        }

        // v1.49: auto_analyze and auto_apply are independent flags returned by the API.
        //   - auto_analyze=true,  auto_apply=true  -> full pipeline (analyze → approve → apply).
        //   - auto_analyze=true,  auto_apply=false -> analyze, then stop. Dashboard approves & applies.
        //   - auto_analyze=false                   -> stop after ingest. Dashboard runs everything.
        // Older API builds that don't return `auto_apply` default to false here, so the connector
        // stops after analyze rather than chain into auto-apply. The server-side approve gate
        // (409 auto_apply_not_enabled) is the authoritative safety net for any drift.
        $autoAnalyze = !empty($item['auto_analyze']);
        $autoApply = !empty($item['auto_apply']);
        $ingestedStatus = $item['status'] ?? 'pending';
        if (!$autoAnalyze || in_array($ingestedStatus, ['ignored', 'excluded', 'fixed', 'analysis_failed'], true)) {
            echo "Auto-analysis not enabled or error skipped (status={$ingestedStatus}); stopping after ingest.\n";
            return;
        }

        $analyzeOutcome = $this->analyzeAndWait((string) $id);
        if (($analyzeOutcome['status'] ?? '') === 'analysis_failed') {
            echo "Analysis permanently failed after automatic retries; stopping auto-pipeline.\n";
            return;
        }
        if (($analyzeOutcome['status'] ?? '') === 'protection_mode') {
            return;
        }

        // v1.49: only chain into approve+apply when autoApply is also true. Otherwise the
        // human approves & applies the analyzed fix from the dashboard.
        if (!$autoApply) {
            echo "Auto-apply not enabled for this site; stopping after analyze. "
                . "Review & approve from the dashboard.\n";
            return;
        }

        $waitStatus = (string) ($analyzeOutcome['status'] ?? '');
        $alreadyApproved = patcherly_is_already_approved_apply_status($waitStatus);
        if (!$alreadyApproved && !patcherly_is_fix_approve_status($waitStatus)) {
            echo "Analysis finished without an approvable draft (status="
                . ($waitStatus !== '' ? $waitStatus : 'unknown')
                . "); stopping auto-pipeline.\n";
            return;
        }

        if ($alreadyApproved) {
            echo "Error already approved (status={$waitStatus}); fetching fix payload...\n";
        } else {
            // Approve the fix before fetching it. Soft-stop on nested/top-level 409 codes.
            $pathApprove = PatcherlyApiPaths::appPath('errors', (string) $id, 'approve');
            [$approveBody, $approveCode] = $this->sendSignedWithStatus('POST', $pathApprove, null, [], true);
            if ($this->handleProtectionModeHttp((int) $approveCode, is_string($approveBody) ? $approveBody : '')) {
                return;
            }
            if ($approveCode === 409) {
                $approveData = $approveBody ? json_decode($approveBody, true) : [];
                $detail = patcherly_http_error_detail($approveData);
                $code = patcherly_http_error_code($approveData);
                if ($code === 'low_confidence_confirmation_required') {
                    $conf = $detail['confidence'] ?? '?';
                    $thresh = $detail['threshold'] ?? '?';
                    echo "Fix confidence too low to auto-approve ({$conf}% < {$thresh}%); "
                        . "stopping auto-pipeline - review and approve from the dashboard.\n";
                    return;
                }
                if ($code === 'auto_apply_not_enabled') {
                    echo "Auto-apply not enabled for this site (server-side gate); stopping "
                        . "auto-pipeline - review and approve from the dashboard.\n";
                    return;
                }
                if ($code === 'empty_fix') {
                    echo "No analysis fix available to approve (empty_fix); stopping auto-pipeline.\n";
                    return;
                }
                if ($code === 'error_path_blocked') {
                    echo "Approve blocked by path rules (error_path_blocked); stopping auto-pipeline.\n";
                    return;
                }
                if ($code === 'approve_requires_post_analysis') {
                    echo "Approve requires post-analysis status (approve_requires_post_analysis); "
                        . "stopping auto-pipeline.\n";
                    return;
                }
                if (patcherly_is_approve_409_soft_stop($code)) {
                    echo "approve soft-stop ({$code}); stopping auto-pipeline.\n";
                    return;
                }
                $label = $code !== null && $code !== '' ? $code : 'unknown';
                echo "approve returned 409 ({$label}); stopping auto-pipeline.\n";
                return;
            }
            if ($approveCode < 200 || $approveCode >= 300) {
                throw new \Exception("approve failed: {$approveCode}");
            }
            echo "Fix approved; fetching fix payload...\n";
        }

        // Get fix with response headers for HMAC verification
        $path3 = PatcherlyApiPaths::appPath('errors', (string) $id, 'fix');
        $url = $this->buildApiEndpoint($path3);
        $reqHeaders = $this->buildAuthHeaders('GET', $path3, '');
        $responseHeaders = [];
        $fixHttpCode = 0;
        $r3 = $this->sendGet($url, $reqHeaders, $responseHeaders, $fixHttpCode);
        if ($this->handleProtectionModeHttp((int) $fixHttpCode, is_string($r3) ? $r3 : '')) {
            return;
        }
        if ($fixHttpCode < 200 || $fixHttpCode >= 300) {
            throw new \Exception("get fix failed: {$fixHttpCode}");
        }
        
        // Verify HMAC signature (MANDATORY - always required)
        $responseSignature = $responseHeaders['x-patcherly-signature'] ?? null;
        $responseTimestamp = $responseHeaders['x-patcherly-timestamp'] ?? null;
        if (!$this->verifyResponseHmac('GET', $path3, $r3, $responseSignature, $responseTimestamp)) {
            throw new Exception("HMAC signature verification failed for fix response - patch rejected for security");
        }
        
        $data = $r3 ? json_decode($r3, true) : null;
        if (is_array($data) && !empty($data['suspicious'])) {
            error_log(self::SUSPICIOUS_REFUSAL_MSG);
            $this->postRefusedApplyResult((string) $id, self::SUSPICIOUS_REFUSAL_MSG, 'suspicious patch');
            return;
        }
        if (isset($data['fix']) && is_string($data['fix']) && trim($data['fix']) !== '') {
            echo "Received fix: " . substr($data['fix'], 0, 100) . "...\n";
            // Fail-closed: missing/non-bool dry_run on /fix → treat as preview-only.
            $targetDryRun = (isset($data['dry_run']) && is_bool($data['dry_run']))
                ? $data['dry_run']
                : true;
            $applyResult = $this->applyFix($data['fix'], $id, $targetDryRun);
            $success = $applyResult['success'] ?? false;

            // v1.47 C1: Post-apply manifest. Only run when apply succeeded AND
            // this is not a dry-run preview - mirrors python/node, which skip
            // the restart in dry-run mode so a preview never bounces the app.
            $postApplyResult = null;
            if ($success && !$targetDryRun) {
                try {
                    $postApplyResult = $this->maybeRunPostApply((string)$id, is_array($data) ? $data : []);
                } catch (\Throwable $e) {
                    error_log('[patcherly] maybeRunPostApply raised: ' . $e->getMessage());
                    $postApplyResult = null;  // fail-open - apply-result must still report
                }
            }

            // Report result back
            $applyPayload = [
                'success' => $success,
                'fix_path' => $this->logFile,
                'message' => $applyResult['message'] ?? ($success ? 'Fix passed local tests.' : 'Fix failed or rolled back.'),            ];
            if (!empty($applyResult['reason'])) {
                $applyPayload['reason'] = $applyResult['reason'];
            }
            if ($targetDryRun) {
                $applyPayload['dry_run'] = true;
            }

            // FixApplyResult expects a flat `backup_path` string. Sending the
            // whole `backup_metadata` array is silently dropped server-side
            // (Pydantic ignores extras), which would leave `backup_path` null
            // in Mongo and break dashboard-initiated rollback.
            if (!empty($applyResult['backup_metadata']['backup_dir'])) {
                $applyPayload['backup_path'] = $applyResult['backup_metadata']['backup_dir'];
            }
            if (!empty($applyResult['backup_metadata']['files']) && is_array($applyResult['backup_metadata']['files'])) {
                $applyPayload['files_affected'] = array_values($applyResult['backup_metadata']['files']);
            } elseif (is_string($data['fix'] ?? null)) {
                $extracted = $this->extractFilesFromFix($data['fix']);
                if (!empty($extracted)) {
                    $applyPayload['files_affected'] = array_values($extracted);
                }
            }

            if ($postApplyResult !== null) {
                $applyPayload['post_apply'] = $postApplyResult;
            }

            // Capture HTTP status so we can detect 409 - server-side CAS already
            // advanced this error (race with another connector callback). Treat
            // 409 as terminal: log, do not retry, continue with the next pending
            // error. The server is canonical.
            [$applyRespBody, $applyStatus] = $this->sendSignedWithStatus('POST', PatcherlyApiPaths::appPath('errors', (string) $id, 'fix', 'apply-result'), $applyPayload);
            if ($applyStatus === 409) {
                $detail = '';
                $decoded = is_string($applyRespBody) ? json_decode($applyRespBody, true) : null;
                if (is_array($decoded) && isset($decoded['detail'])) {
                    $detail = (string)$decoded['detail'];
                }
                error_log("apply-result returned 409 for {$id}; server is canonical, not retrying. detail={$detail}");
            }

            // Optional warm-up before tests when post-apply restart steps actually
            // ran (e.g. systemctl reload php-fpm needs a moment before PHPUnit can
            // reconnect to a pooled DB). Mirrors PATCHERLY_POST_APPLY_TEST_DELAY_SEC
            // in connectors/python/patcherly_agent.py and connectors/nodejs/patcherly_agent.js.
            // Skipped on dry-run (no real restart happened) and when post-apply did
            // not run at all. Note: PHP CLI processes errors sequentially in
            // monitorLogs(), so the per-process apply→post-apply→tests workflow lock
            // used by Python/Node would be uncontended here and is intentionally
            // omitted; the per-error_id dedup in postApplySuccessErrorIds is enough
            // to avoid duplicate restarts within a single agent run.
            $delayRaw = (string)getenv('PATCHERLY_POST_APPLY_TEST_DELAY_SEC');
            $delaySec = is_numeric($delayRaw) ? (float)$delayRaw : 0.0;
            if (
                $delaySec > 0
                && $postApplyResult !== null
                && !empty($postApplyResult['ran'])
                && empty($postApplyResult['dry_run'])
            ) {
                usleep((int)round($delaySec * 1_000_000));
            }

            $this->runTestsAndReport($id, $success);
        } else {
            echo "No fix received from server (empty_fix); reporting apply-result failure.\n";
            $emptyPayload = [
                'success' => false,
                'fix_path' => $this->logFile,
                'message' => 'empty_fix',
            ];
            try {
                [$emptyBody, $emptyStatus] = $this->sendSignedWithStatus(
                    'POST',
                    PatcherlyApiPaths::appPath('errors', (string) $id, 'fix', 'apply-result'),
                    $emptyPayload
                );
                if ($emptyStatus === 409) {
                    error_log("apply-result empty_fix returned 409 for {$id}");
                }
            } catch (\Throwable $e) {
                error_log('[patcherly] apply-result empty_fix failed: ' . $e->getMessage());
            }
        }
    }

    private function extractFilesFromFix($fix) {
        /**
         * Extract file paths from fix content.
         * Handles unified diff format, JSON with patch field, etc.
         * Returns an empty array when nothing is found (caller refuses apply - * never defaults to the monitored log file; WP parity).
         */
        $files = [];
        
        // Try to parse as JSON
        $fixJson = json_decode($fix, true);
        if (is_array($fixJson)) {
            $patchContent = $fixJson['patch'] ?? $fixJson['fix'] ?? null;
            if ($patchContent) $fix = $patchContent;
            $filesAffected = $fixJson['files_affected'] ?? [];
            if (!empty($filesAffected)) $files = array_merge($files, $filesAffected);
        }
        
        // Parse unified diff format
        $lines = explode("\n", $fix);
        foreach ($lines as $line) {
            if (strpos($line, '+++ ') === 0 || strpos($line, '--- ') === 0) {
                $filePath = trim(substr($line, 4));
                if (strpos($filePath, 'a/') === 0 || strpos($filePath, 'b/') === 0) {
                    $filePath = substr($filePath, 2);
                }
                if ($filePath && $filePath !== '/dev/null' && !in_array($filePath, $files)) {
                    $files[] = $filePath;
                }
            }
        }
        
        return $files;
    }

    /**
     * Resolve a patch path to an absolute file under cwd / PATCHERLY_TARGET_ROOTS.
     *
     * AI diffs often use paths like ``app/Logic.php`` while the Docker demo agent
     * already has cwd ``/app`` - without stripping the redundant root segment,
     * backup/apply look for ``/app/app/Logic.php`` and refuse the path.
     */
    /**
     * Resolve a patch path under cwd / PATCHERLY_TARGET_ROOTS.
     * Handles cwd basename matching the first path segment (e.g. cwd `/app` +
     * diff `app/Logic.php` → `/app/Logic.php`). Existence-based - not localhost-only.
     * Prefers exact nested paths; does not fall back to bare basename (wrong-file risk).
     */
    /**
     * True when candidate equals root or is a real descendant (segment-boundary safe).
     * Mirrors Python `_path_is_within` / Node `pathIsWithinRoot`.
     */
    private function pathIsWithinRoot(string $candidatePath, string $rootPath): bool {
        $rootReal = realpath($rootPath);
        if ($rootReal === false) {
            $rootReal = $rootPath;
        }
        $check = $candidatePath;
        if (@file_exists($candidatePath)) {
            $resolved = realpath($candidatePath);
            if ($resolved === false) {
                return false;
            }
            $check = $resolved;
        }
        $rootReal = rtrim(str_replace('\\', '/', (string)$rootReal), '/');
        $checkNorm = rtrim(str_replace('\\', '/', (string)$check), '/');
        if ($checkNorm === $rootReal) {
            return true;
        }
        return strpos($checkNorm, $rootReal . '/') === 0;
    }

    /**
     * Resolve a patch path to an absolute file under cwd / PATCHERLY_TARGET_ROOTS.
     * Prefers exact nested paths; does not fall back to bare basename (wrong-file risk).
     * Never returns an existing absolute path that sits outside allowed roots.
     */
    private function resolvePatchTargetPath(string $filePath): string {
        $filePath = str_replace('\\', '/', trim($filePath));
        if ($filePath === '' || $filePath === '/dev/null') {
            return $filePath;
        }

        $roots = [];
        $configured = getenv('PATCHERLY_TARGET_ROOTS') ?: '';
        foreach (array_filter(array_map('trim', explode(PATH_SEPARATOR, $configured))) as $root) {
            $resolved = realpath($root) ?: $root;
            if ($resolved && !in_array($resolved, $roots, true)) {
                $roots[] = $resolved;
            }
        }
        $cwdReal = realpath(getcwd() ?: '.') ?: (getcwd() ?: '.');
        if ($cwdReal && !in_array($cwdReal, $roots, true)) {
            $roots[] = $cwdReal;
        }

        $strippedUnder = static function (string $root, string $normalized): ?string {
            $rootBase = basename(rtrim(str_replace('\\', '/', $root), '/'));
            if ($rootBase !== '' && strpos($normalized, $rootBase . '/') === 0) {
                return rtrim($root, '/\\') . DIRECTORY_SEPARATOR . substr($normalized, strlen($rootBase) + 1);
            }
            return null;
        };

        $candidates = [
            $filePath,
            $cwdReal . DIRECTORY_SEPARATOR . ltrim($filePath, '/'),
            __DIR__ . '/' . $filePath,
            __DIR__ . '/src/' . $filePath,
            __DIR__ . '/app/' . $filePath,
        ];
        foreach ($roots as $root) {
            $candidates[] = $root . DIRECTORY_SEPARATOR . ltrim($filePath, '/');
            $stripped = $strippedUnder((string)$root, $filePath);
            if ($stripped !== null) {
                $candidates[] = $stripped;
            }
        }

        foreach ($candidates as $candidate) {
            if ($candidate && @file_exists($candidate)) {
                $real = realpath($candidate);
                if ($real !== false) {
                    foreach ($roots as $root) {
                        if ($this->pathIsWithinRoot($real, (string)$root)) {
                            return $real;
                        }
                    }
                }
            }
        }

        foreach ($roots as $root) {
            $stripped = $strippedUnder((string)$root, $filePath);
            if ($stripped !== null) {
                return $stripped;
            }
        }
        // Non-existent / escaped absolute - stay under roots (Python parity).
        $underCwd = $cwdReal . DIRECTORY_SEPARATOR . ltrim($filePath, '/');
        // When $filePath is absolute, prefer basename under cwd rather than escaping.
        if ($filePath !== '' && ($filePath[0] === '/' || preg_match('/^[A-Za-z]:\//', $filePath))) {
            $underCwd = rtrim((string)$cwdReal, '/\\') . DIRECTORY_SEPARATOR . basename($filePath);
        }
        foreach ($roots as $root) {
            if ($this->pathIsWithinRoot($underCwd, (string)$root)) {
                return $underCwd;
            }
        }
        return rtrim((string)$cwdReal, '/\\') . DIRECTORY_SEPARATOR . basename($filePath);
    }

    /**
     * Child env for post-apply steps: inherit process env, strip Patcherly auth keys.
     * Customer app secrets (DATABASE_URL, etc.) remain for restart scripts.
     *
     * @return array<string, string>
     */
    private function buildPostApplyChildEnv(): array {
        $merged = [];
        $all = getenv();
        if (is_array($all)) {
            foreach ($all as $k => $v) {
                if (is_string($k) && is_string($v)) {
                    $merged[$k] = $v;
                }
            }
        }
        $dropExact = [
            'PATCHERLY_OAUTH_CLIENT_ID' => true,
            'PATCHERLY_OAUTH_CLIENT_SECRET' => true,
            'PATCHERLY_CLIENT_ID' => true,
            'PATCHERLY_CLIENT_SECRET' => true,
            'PATCHERLY_ACCESS_TOKEN' => true,
            'PATCHERLY_REFRESH_TOKEN' => true,
            'PATCHERLY_TOKEN' => true,
            'PATCHERLY_HMAC_SECRET' => true,
            'PATCHERLY_API_KEY' => true,
        ];
        foreach (array_keys($merged) as $key) {
            if (isset($dropExact[$key]) || preg_match('/^PATCHERLY_.*(SECRET|TOKEN|PASSWORD|CREDENTIAL|API_KEY)/i', $key)) {
                unset($merged[$key]);
            }
        }
        return $merged;
    }

    public function applyFix($fix, $errorId = null, $dryRun = false) {
        echo "Applying fix (dry_run=" . ($dryRun ? 'true' : 'false') . "): " . substr($fix, 0, 100) . "...\n";
        
        // Extract file paths from fix - resolve so allow-list checks
        // see /app/Logic.php rather than a cwd-relative app/Logic.php miss.
        $filesToBackup = [];
        foreach ($this->extractFilesFromFix($fix) as $rawPath) {
            $filesToBackup[] = $this->resolvePatchTargetPath((string)$rawPath);
        }
        if (empty($filesToBackup)) {
            return [
                'success' => false,
                'message' => 'Fix payload does not reference any files to backup and apply.',
                'reason' => 'no_files_in_fix',
                'backup_metadata' => null,
            ];
        }

        // Order: parse → canApply preflight → backup → write.
        // Stale / parse fails must not create a pre-apply backup then roll it back.
        $backupMetadata = null;
        try {
            try {
                $filePatches = $this->patchApplicator->parsePatch($fix);
            } catch (PatchParseError $e) {
                echo "Failed to parse patch (fail closed): {$e->getMessage()}\n";
                return [
                    'success' => false,
                    'message' => "Unsupported patch format: {$e->getMessage()}",
                    'reason' => 'unsupported_patch_format',
                    'backup_metadata' => null,
                ];
            }

            echo "Parsed patch: " . count($filePatches) . " file(s) to modify\n";
            $resolved = [];
            foreach ($filePatches as $filePatch) {
                $filePath = $this->resolvePatchTargetPath((string)$filePatch->filePath);
                if ($this->isPathExcluded((string)$filePath)) {
                    return [
                        'success' => false,
                        'message' => "Refusing to apply patch to excluded path: {$filePath}",
                        'backup_metadata' => null,
                    ];
                }
                $preflight = $this->patchApplicator->applyPatch(
                    $filePatch,
                    $filePath,
                    true, // dry-run canApply / already-applied check
                    true
                );
                if (empty($preflight['success'])) {
                    $stale_reason = !empty($preflight['reason']) ? (string) $preflight['reason'] : null;
                    if ($stale_reason === null
                        && function_exists('patcherly_is_source_stale_can_apply_error')
                        && patcherly_is_source_stale_can_apply_error((string) ($preflight['message'] ?? ''))) {
                        $stale_reason = 'source_stale';
                    }
                    $fail = [
                        'success' => false,
                        'message' => "Failed to apply patch to {$filePatch->filePath}: {$preflight['message']}",
                        'backup_metadata' => null,
                    ];
                    if ($stale_reason !== null) {
                        $fail['reason'] = $stale_reason;
                    }
                    return $fail;
                }
                $resolved[] = [$filePatch, $filePath];
            }

            if ($dryRun) {
                return [
                    'success' => true,
                    'message' => "Dry-run: Patch would be applied to " . count($resolved) . " file(s).",
                    'backup_metadata' => null,
                ];
            }

            // For example, the report of the first apply got lost. A new backup would hold the patched
            // code, so a rollback needs the one made before.
            if (!array_filter($resolved, static fn($item) => !$item[0]->isAlreadyApplied())) {
                return [
                    'success' => true,
                    'message' => 'Patch already applied.',
                    'backup_metadata' => $this->backupManager->latestBackup($errorId),
                ];
            }

            $backupErrorId = $errorId ?: 'manual_' . bin2hex(random_bytes(4));
            $backupMetadata = $this->backupManager->createBackup(
                $backupErrorId,
                $filesToBackup,
                true, // compress
                true  // verify
            );
            echo "Created backup: {$backupMetadata['backup_dir']}\n";

            $appliedFiles = [];
            $syntaxErrorsAll = [];
            foreach ($resolved as [$filePatch, $filePath]) {
                $result = $this->patchApplicator->applyPatch(
                    $filePatch,
                    $filePath,
                    false,
                    true
                );
                if (empty($result['success'])) {
                    $stale_reason = !empty($result['reason']) ? (string) $result['reason'] : null;
                    if ($stale_reason === null
                        && function_exists('patcherly_is_source_stale_can_apply_error')
                        && patcherly_is_source_stale_can_apply_error((string) ($result['message'] ?? ''))) {
                        $stale_reason = 'source_stale';
                    }
                    throw new PatchApplyError(
                        "Failed to apply patch to {$filePatch->filePath}: {$result['message']}",
                        $stale_reason
                    );
                }
                if (!empty($result['syntaxErrors'])) {
                    foreach ($result['syntaxErrors'] as $err) {
                        $syntaxErrorsAll[] = "{$filePatch->filePath}: {$err}";
                    }
                }
                $appliedFiles[] = $filePath;
                echo "Applied patch to {$filePath}: {$result['message']}\n";
            }

            if (!empty($syntaxErrorsAll)) {
                echo "Syntax errors after patch application: " . implode('; ', $syntaxErrorsAll) . "\n";
                if ($backupMetadata) {
                    $this->rollbackFromBackup($backupMetadata);
                }
                return [
                    'success' => false,
                    'message' => 'Syntax validation failed: ' . implode('; ', $syntaxErrorsAll),
                    'backup_metadata' => $backupMetadata
                ];
            }

            return [
                'success' => true,
                'message' => "Patch applied successfully to " . count($appliedFiles) . " file(s).",
                'backup_metadata' => $backupMetadata
            ];
        } catch (PatchApplyError $e) {
            echo "Failed to apply patch: {$e->getMessage()}\n";
            if ($backupMetadata) {
                $this->rollbackFromBackup($backupMetadata);
            }
            $fail = [
                'success' => false,
                'message' => $e->getMessage(),
                'backup_metadata' => $backupMetadata
            ];
            $reason = is_string($e->reason ?? null) && $e->reason !== '' ? $e->reason : null;
            if ($reason === null && function_exists('patcherly_is_source_stale_can_apply_error')
                && patcherly_is_source_stale_can_apply_error($e->getMessage())) {
                $reason = 'source_stale';
            }
            if ($reason !== null) {
                $fail['reason'] = $reason;
            }
            return $fail;
        } catch (Exception $e) {
            echo "Exception during fix application: " . $e->getMessage() . "\n";
            if ($backupMetadata) {
                $this->rollbackFromBackup($backupMetadata);
            }
            return ['success' => false, 'message' => 'Exception during fix application: ' . $e->getMessage(), 'backup_metadata' => $backupMetadata];
        }
    }
    
    private function rollbackFromBackup($backupMetadata) {
        if (!$backupMetadata) {
            echo "No backup metadata provided for rollback\n";
            return false;
        }
        
        try {
            $success = $this->backupManager->restoreBackup($backupMetadata['backup_dir']);
            if ($success) {
                echo "Rollback from backup successful: {$backupMetadata['backup_dir']}\n";
            } else {
                echo "Rollback from backup failed: {$backupMetadata['backup_dir']}\n";
            }
            return $success;
        } catch (Exception $e) {
            echo "Exception during rollback from backup: " . $e->getMessage() . "\n";
            return false;
        }
    }

    private function sendPostJson($url, $data, $headers = []) {
        $ch = curl_init($url);
        $h = ['Content-Type: application/json'];
        foreach ($headers as $k => $v) { $h[] = $k . ': ' . $v; }
        curl_setopt($ch, CURLOPT_HTTPHEADER, $h);
        curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
        curl_setopt($ch, CURLOPT_POST, true);
        curl_setopt($ch, CURLOPT_POSTFIELDS, json_encode($data, JSON_INVALID_UTF8_SUBSTITUTE));
        curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, true);
        curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 2);
        curl_setopt($ch, CURLOPT_HEADER, true);
        $response = curl_exec($ch);
        if(curl_errno($ch)) {
            echo 'cURL error: ' . curl_error($ch) . "\n";
            $response = false;
        }
        $status = 0;
        $body = '';
        if ($response !== false) {
            $header_size = curl_getinfo($ch, CURLINFO_HEADER_SIZE);
            $status = curl_getinfo($ch, CURLINFO_HTTP_CODE);
            $body = substr($response, $header_size);
        }
        curl_close($ch);
        if ($response === false) return false;
        if ($status === 409) return 409;
        return $body;
    }
    /**
     * Phase-4 (v1.46) - Resolve OAuth credentials, cache on success.
     *
     * Negative results are NOT cached: operators often start the agent before
     * ``patcherly login`` writes ``credentials.json``. Re-stat the file on each
     * call until a valid bundle is loaded (then cache for the process lifetime;
     * refresh updates ``$this->oauthCreds`` in place).
     */
    private function resolveOAuthCreds(): ?array {
        if ($this->oauthCreds !== null) {
            return $this->oauthCreds;
        }
        if (!$this->oauthCredFile || !is_file($this->oauthCredFile)) {
            return null;
        }
        $raw = @file_get_contents($this->oauthCredFile);
        if ($raw === false) {
            error_log("[patcherly] credential file unreadable: {$this->oauthCredFile}");
            return null;
        }
        $bundle = json_decode($raw, true);
        if (!is_array($bundle) || empty($bundle['access_token']) || empty($bundle['hmac_secret'])) {
            return null;
        }
        $this->oauthCreds = $bundle;
        return $bundle;
    }

    /**
     * Refresh the OAuth bundle when within 30s of expiry, persisting the new
     * tokens back to ``credentials.json``. Returns the (possibly refreshed)
     * bundle, or ``null`` if refresh fails (operator must run ``patcherly login``).
     */
    private function ensureFreshOAuth(): ?array {
        require_once __DIR__ . '/oauth_client.php';
        $creds = $this->resolveOAuthCreds();
        if (!$creds) return null;
        if (patcherly_oauth_on_hold($creds)) {
            $this->oauthCreds = null; // read the file again next time: `patcherly login` ends the stop
            return null;
        }
        $expiresAt = $creds['expires_at'] ?? null;
        $needsRefresh = false;
        if ($expiresAt) {
            $ts = strtotime((string)$expiresAt);
            if ($ts === false || $ts - 30 <= time()) $needsRefresh = true;
        }
        if (!$needsRefresh) return $creds;
        require_once __DIR__ . '/credential_store.php';
        $store = new PatcherlyCredentialStore($this->oauthCredFile);
        try {
            $fresh = patcherly_oauth_ensure_fresh_token($this->serverUrl, $this->oauthClientId, $store);
        } catch (\Throwable $e) {
            error_log("[patcherly] OAuth refresh failed: {$e->getMessage()}. Run `patcherly login`.");
            return null;
        }
        if (!is_array($fresh) || empty($fresh['access_token'])) return null;
        $this->oauthCreds = $fresh;
        return $fresh;
    }

    /**
     * Build the auth-and-signing headers for an outbound request.
     *
     * OAuth mode: ``Authorization: Bearer …`` + ``X-Patcherly-Timestamp``
     *             + ``X-Patcherly-Signature`` (HMAC-SHA256 over
     *             ``METHOD\npath\nts\nbody``, hex).
     *
     * If no valid OAuth credentials are available there is no ``Authorization``
     * header and the caller must not send the request.
     *
     * Caller-supplied headers take precedence (e.g. ``Content-Type``).
     */
    private function buildAuthHeaders(string $method, string $path, string $body, array $headers = []): array {
        $creds = $this->ensureFreshOAuth();
        if ($creds) {
            $ts = patcherly_next_hmac_timestamp();
            $sig = hash_hmac('sha256', strtoupper($method) . "\n" . $path . "\n" . $ts . "\n" . $body, $creds['hmac_secret']);
            $headers['Authorization'] = 'Bearer ' . $creds['access_token'];
            $headers['X-Patcherly-Timestamp'] = $ts;
            $headers['X-Patcherly-Signature'] = $sig;
            if (!empty($creds['hmac_secret_id'])) {
                $headers['X-Patcherly-Hmac-Kid'] = $creds['hmac_secret_id'];
            }
        }
        // Canonical connector UA so API logs / Sentry can attribute traffic (tag: connector=php).
        if (!isset($headers['User-Agent'])) {
            $ver = (defined('PATCHERLY_CONNECTOR_VERSION') && PATCHERLY_CONNECTOR_VERSION !== '')
                ? (string) PATCHERLY_CONNECTOR_VERSION
                : '';
            $headers['User-Agent'] = $ver !== ''
                ? 'patcherly-connector-php/' . $ver
                : 'patcherly-connector-php';
        }
        return $headers;
    }

    /**
     * Start durable analysis (analyze-async) and wait for terminal status via analysis-wait.
     * Central API owns retries; sleeps locally on retry_after_seconds between long-polls.
     *
     * @return array<string, mixed>
     */
    private function analyzeAndWait(string $errorId): array {
        $maxWall = 8 * 60 * 60;
        $started = time();
        $asyncPath = PatcherlyApiPaths::appPath('errors', $errorId, 'analyze-async');
        // Empty body - parity with Python/Node (HMAC covers body; do not send "[]"/"{}").
        [$startBody, $startCode] = $this->sendSignedWithStatus('POST', $asyncPath, null, [], true);
        if ($this->handleProtectionModeHttp((int) $startCode, is_string($startBody) ? $startBody : '')) {
            return ['terminal' => false, 'status' => 'protection_mode', 'error_id' => $errorId];
        }
        if ($startCode < 200 || $startCode >= 300) {
            throw new \Exception("analyze-async failed: {$startCode}");
        }

        $waitPath = PatcherlyApiPaths::appPath('errors', $errorId, 'analysis-wait');
        $waitSignPath = $waitPath . '?timeout=30';
        while ((time() - $started) < $maxWall) {
            [$waitBody, $waitCode] = $this->sendSignedWithStatus('GET', $waitSignPath, []);
            if ($this->handleProtectionModeHttp((int) $waitCode, is_string($waitBody) ? $waitBody : '')) {
                return ['terminal' => false, 'status' => 'protection_mode', 'error_id' => $errorId];
            }
            if ($waitCode < 200 || $waitCode >= 300) {
                throw new \Exception("analysis-wait failed: {$waitCode}");
            }
            $data = json_decode(is_string($waitBody) ? $waitBody : '', true);
            if (!is_array($data)) {
                $data = [];
            }
            if (!empty($data['terminal'])) {
                return $data;
            }
            $sleepSec = max(5, (int) ($data['retry_after_seconds'] ?? 30));
            sleep($sleepSec);
        }
        throw new \Exception("analysis-wait exceeded 8h wall clock for error {$errorId}");
    }

    private function sendSigned($method, $path, $data = null, $headers = []) {
        $url = (strpos($path, 'http') === 0) ? $path : $this->buildApiEndpoint($path);
        $body = ($method === 'GET') ? '' : json_encode($data ?: [], JSON_INVALID_UTF8_SUBSTITUTE);
        $headers = $this->buildAuthHeaders($method, $path, $body, $headers);
        if (!isset($headers['Authorization'])) return false;
        if ($method === 'GET') return $this->sendGet($url, $headers);
        return $this->sendPostJson($url, $data ?: [], $headers);
    }

    /**
     * Like sendSigned but returns [$responseBody, $httpStatusCode] so callers can
     * inspect specific status codes (e.g. 409 low_confidence_confirmation_required).
     *
     * @return array{string|false, int}  [$body, $statusCode]
     */
    /**
     * @param bool $emptyBody When true, POST with an empty body (sign '' and send '').
     *                        Use for analyze-async / approve - not for JSON payloads.
     * @return array{string|false, int}  [$body, $statusCode]
     */
    private function sendSignedWithStatus(string $method, string $path, $data = null, array $headers = [], bool $emptyBody = false): array {
        $url = (strpos($path, 'http') === 0) ? $path : $this->buildApiEndpoint($path);
        if ($method === 'GET' || $emptyBody) {
            $bodyStr = '';
        } else {
            $bodyStr = json_encode($data ?? [], JSON_INVALID_UTF8_SUBSTITUTE);
        }
        $headers = $this->buildAuthHeaders($method, $path, $bodyStr, $headers);
        if (!isset($headers['Authorization'])) return [false, 0];
        $ch = curl_init($url);
        $h = ['Content-Type: application/json'];
        foreach ($headers as $k => $v) { $h[] = $k . ': ' . $v; }
        curl_setopt($ch, CURLOPT_HTTPHEADER, $h);
        curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
        curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, true);
        curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 2);
        curl_setopt($ch, CURLOPT_HEADER, true);
        if ($method !== 'GET') {
            curl_setopt($ch, CURLOPT_POST, true);
            curl_setopt($ch, CURLOPT_POSTFIELDS, $bodyStr);
        }
        $raw = curl_exec($ch);
        $statusCode = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $headerSize = (int)curl_getinfo($ch, CURLINFO_HEADER_SIZE);
        $body = ($raw !== false) ? substr($raw, $headerSize) : false;
        curl_close($ch);
        return [$body, $statusCode];
    }

    private function loadOrDiscoverIds() : void {
        // Load cached ids if present
        try {
            if (is_string($this->idsPath) && file_exists($this->idsPath)) {
                $json = json_decode(@file_get_contents($this->idsPath), true);
                if (is_array($json)) {
                    $this->tenantId = isset($json['tenant_id']) ? (string)$json['tenant_id'] : null;
                    $this->targetId = isset($json['target_id']) ? (string)$json['target_id'] : null;
                    $this->excludePaths = isset($json['exclude_paths']) && is_array($json['exclude_paths']) ? $json['exclude_paths'] : [];
                    // Force connector-status refresh after process start so log_readiness_pending runs.
                    $this->excludePathsCacheTime = 0;
                }
                if ($this->tenantId && $this->targetId) return;
            }
        } catch (\Throwable $e) {
            // ignore read errors
        }
        // Discover via connector-status using OAuth bearer token
        $creds = $this->ensureFreshOAuth();
        if (!$creds) {
            echo "OAuth credentials not found. Run `patcherly login` to authenticate.\n";
            return;
        }
        [$resp, $httpCode] = $this->sendSignedWithStatus('GET', $this->connectorStatusPathWithVersion());
        if ($resp === false || $httpCode !== 200) {
            if ($httpCode === 401) {
                echo "OAuth authentication failed. Run `patcherly login` to re-authenticate.\n";
            } elseif ($httpCode >= 500) {
                echo "API server error (status $httpCode): API may be down or experiencing issues.\n";
                echo "Will retry on next discovery attempt. Agent will continue monitoring logs.\n";
            } else {
                echo "API request failed (HTTP $httpCode). API may be down or unreachable.\n";
                echo "Will retry on next discovery attempt. Agent will continue monitoring logs.\n";
            }
            return;
        }
        $j = json_decode($resp, true);
        if (is_array($j)) {
            if (isset($j['tenant_id'])) $this->tenantId = (string)$j['tenant_id'];
            if (isset($j['target_id'])) $this->targetId = (string)$j['target_id'];
            if (isset($j['exclude_paths']) && is_array($j['exclude_paths'])) {
                $this->excludePaths = $j['exclude_paths'];
                $this->excludePathsCacheTime = time();
            }
        }
        // Persist if both are known
        if ($this->tenantId && $this->targetId) {
            try { 
                @file_put_contents($this->idsPath, json_encode([
                    'tenant_id' => $this->tenantId, 
                    'target_id' => $this->targetId,
                    'exclude_paths' => $this->excludePaths,
                    'exclude_paths_cache_time' => $this->excludePathsCacheTime
                ], JSON_PRETTY_PRINT)); 
            } catch (\Throwable $e) {}
        }
    }
    
    private function updateExcludePaths() : void {
        // Update exclude_paths from connector-status endpoint if cache is stale
        $currentTime = time();
        if ($currentTime - $this->excludePathsCacheTime < $this->excludePathsCacheTtl) {
            return; // Cache still valid
        }
        
        if (!$this->ensureFreshOAuth()) return;
        
        try {
            [$response, $httpCode] = $this->sendSignedWithStatus('GET', $this->connectorStatusPathWithVersion());
            
            if ($response !== false && $httpCode === 200) {
                $j = json_decode($response, true);
                if (is_array($j) && isset($j['exclude_paths']) && is_array($j['exclude_paths'])) {
                    $this->excludePaths = $j['exclude_paths'];
                    $this->excludePathsCacheTime = $currentTime;
                    // Update cache file
                    try {
                        if (file_exists($this->idsPath)) {
                            $json = json_decode(@file_get_contents($this->idsPath), true);
                            if (is_array($json)) {
                                $json['exclude_paths'] = $this->excludePaths;
                                $json['exclude_paths_cache_time'] = $this->excludePathsCacheTime;
                                file_put_contents($this->idsPath, json_encode($json, JSON_PRETTY_PRINT));
                            }
                        }
                    } catch (\Throwable $e) {
                        // Non-critical
                    }
                }
                $reconnect = (isset($j['reconnect']) && is_array($j['reconnect'])) ? $j['reconnect'] : [];
                $phase = isset($reconnect['phase']) && is_string($reconnect['phase']) ? $reconnect['phase'] : '';
                $pendingUpdate = isset($j['connector_update']) && is_array($j['connector_update']);
                // Soft/server reconnect or pending archive update: poll ~60s (default 300s).
                $this->excludePathsCacheTtl = ($phase === 'soft_hold' || $phase === 'server_retrying' || $pendingUpdate) ? 60 : 300;
                $nudgeAt = isset($reconnect['nudge_requested_at']) && is_string($reconnect['nudge_requested_at'])
                    ? $reconnect['nudge_requested_at']
                    : '';
                if ($nudgeAt !== '' && $nudgeAt !== $this->lastReconnectNudgeAt) {
                    $this->lastReconnectNudgeAt = $nudgeAt;
                    try {
                        require_once __DIR__ . '/oauth_client.php';
                        require_once __DIR__ . '/credential_store.php';
                        $store = new PatcherlyCredentialStore($this->oauthCredFile);
                        $fresh = patcherly_oauth_ensure_fresh_token($this->serverUrl, $this->oauthClientId, $store);
                        patcherly_oauth_signal_reconnect_recovered_best_effort(
                            $this->serverUrl,
                            is_string($fresh['access_token'] ?? null) ? $fresh['access_token'] : null,
                            is_string($fresh['hmac_secret'] ?? null) ? $fresh['hmac_secret'] : null,
                            is_string($fresh['hmac_secret_id'] ?? null) ? $fresh['hmac_secret_id'] : null
                        );
                    } catch (\Throwable $e) {
                        // Non-critical
                    }
                }
                // Archive self-update: suppress only under Protection mode / Pause.
                if ($pendingUpdate && empty($j['protection_mode_active'])) {
                    $this->maybeApplyConnectorUpdate($j['connector_update']);
                }
                if (!empty($j['log_readiness_pending'])) {
                    $this->maybeReportLogReadiness();
                }
                // Dashboard "Request refresh": re-collect site context now (the upload clears the request).
                if (!empty($j['context_refresh_requested'])) {
                    $this->collectAndUploadContext(true);
                }
                $this->maybeSendHistorySummary();
            }
        } catch (\Throwable $e) {
            // Non-critical
        }
    }

    /**
     * Readiness-only ~64KiB sample → report. Does not enqueue ingest or move EOF offsets.
     */
    private function maybeReportLogReadiness(): void
    {
        if (!$this->targetId) {
            return;
        }
        if ($this->logReadinessInflight) {
            return;
        }
        $this->logReadinessInflight = true;
        try {
            $paths = $this->serverLogPaths ?: [$this->logFile];
            $samplePath = null;
            $events = [];
            foreach ($paths as $logPath) {
                if (!is_string($logPath) || $logPath === '' || !is_readable($logPath)) {
                    continue;
                }
                $samplePath = $logPath;
                $size = (int) @filesize($logPath);
                $start = max(0, $size - 65536);
                $fh = @fopen($logPath, 'rb');
                if ($fh === false) {
                    continue;
                }
                try {
                    if ($start > 0) {
                        fseek($fh, $start);
                    }
                    $raw = stream_get_contents($fh);
                    $text = is_string($raw) ? $raw : '';
                    $lines = preg_split("/\r\n|\n|\r/", $text) ?: [];
                    $lines = array_values(array_filter($lines, static function ($ln) {
                        return is_string($ln) && trim($ln) !== '';
                    }));
                    $events = array_slice($lines, -40);
                } finally {
                    fclose($fh);
                }
                break;
            }
            $pathSuffix = PatcherlyApiPaths::appPath(
                'targets',
                (string) $this->targetId,
                'connector-log-readiness-report'
            );
            $payload = [
                'path' => $samplePath,
                'events' => $events,
                'trigger' => 'connector',
            ];
            $this->sendSigned('POST', $pathSuffix, $payload);
        } catch (\Throwable $e) {
            // Non-critical
        } finally {
            $this->logReadinessInflight = false;
        }
    }

    /**
     * One-time log history summary for the dashboard first-run setup: asks the
     * API whether to scan, reads the end of each monitored log, groups the error
     * lines of the last days (sanitized) and sends one summary. Never ingested as
     * errors. The API answers scan=false once a summary exists.
     */
    private function maybeSendHistorySummary(): void
    {
        if ($this->historySummaryDone || !$this->targetId) {
            return;
        }
        try {
            $base = PatcherlyApiPaths::appPath('targets', (string) $this->targetId, 'history-summary');
            [$raw, $code] = $this->sendSignedWithStatus('GET', $base . '/request');
            if ($code === 404) {
                $this->historySummaryDone = true;
                return;
            }
            $req = $code === 200 && is_string($raw) ? json_decode($raw, true) : null;
            if (!is_array($req)) {
                return;
            }
            if (empty($req['scan'])) {
                $this->historySummaryDone = true;
                return;
            }
            require_once __DIR__ . '/lib/history_summary.php';
            require_once __DIR__ . '/sanitizer.php';
            $paths = array_values(array_filter($this->monitoredLogPaths(), static function ($p) {
                return is_string($p) && is_readable($p);
            }));
            $budget = $paths ? intdiv(max(1, (int) ($req['max_bytes'] ?? 2097152)), count($paths)) : 0;
            $events = [];
            foreach ($paths as $path) {
                $lines = [];
                foreach (preg_split("/\r\n|\n|\r/", patcherly_shared_history_read_tail($path, $budget)) ?: [] as $line) {
                    foreach ($this->splitLogOccurrences((string) $line) as $occurrence) {
                        $lines[] = $occurrence . "\n";
                    }
                }
                foreach ($this->extractErrorEvents($lines) as $event) {
                    $events[] = \Patcherly\Connector\Sanitizer::sanitizeLogLineForIngest($event);
                }
            }
            $windowDays = max(1, (int) ($req['window_days'] ?? 30));
            $groups = patcherly_shared_history_group_events($events, time() - $windowDays * 86400, (int) ($req['max_groups'] ?? 200));
            [, $postCode] = $this->sendSignedWithStatus('POST', $base, ['window_days' => $windowDays, 'groups' => $groups]);
            if (($postCode >= 200 && $postCode < 300) || $postCode === 404 || $postCode === 409) {
                $this->historySummaryDone = true;
            }
        } catch (\Throwable $e) {
            // Non-critical: retried on the next connector-status poll.
        }
    }

    /**
     * Download+verify CDN archive when status returns connector_update intent.
     *
     * @param mixed $intent
     */
    private function maybeApplyConnectorUpdate($intent): void
    {
        if (!is_array($intent) || !$this->targetId) {
            return;
        }
        try {
            [$ok, $reason, $version] = PatcherlySelfUpdate::applyArchiveUpdate($intent, PATCHERLY_CONNECTOR_VERSION);
            $this->reportConnectorUpdate(
                $ok,
                $version,
                $ok ? null : $reason,
                $ok ? ($intent['reason'] ?? null) : $reason
            );
            if ($ok) {
                PatcherlySelfUpdate::scheduleRestartBestEffort();
            }
        } catch (\Throwable $exc) {
            error_log('[patcherly] Connector self-update failed: ' . $exc->getMessage());
            try {
                $this->reportConnectorUpdate(false, null, get_class($exc), 'error');
            } catch (\Throwable $e) {
                // ignore
            }
        }
    }

    /**
     * @param bool $ok
     * @param string|null $version
     * @param string|null $error
     * @param mixed $reason
     */
    private function reportConnectorUpdate(bool $ok, ?string $version, ?string $error, $reason): void
    {
        if (!$this->targetId || !$this->ensureFreshOAuth()) {
            return;
        }
        $path = PatcherlyApiPaths::appPath('targets', (string) $this->targetId, 'connector-update-report');
        $payload = ['ok' => $ok];
        if ($version !== null) {
            $payload['version'] = $version;
        }
        if ($error !== null) {
            $payload['error'] = $error;
        }
        if (is_string($reason)) {
            $payload['reason'] = $reason;
        }
        $this->sendSigned('POST', $path, $payload);
    }

    private function isPathExcluded($filePath) : bool {
        // Check if a file path matches any exclusion pattern (PRIMARY filtering).
        // Never no-op when the API cache is empty — apply the monitoring floor so
        // vendor/node_modules noise is dropped before POST (server still defends).
        $excludePaths = $this->effectiveExcludePaths();
        if (empty($excludePaths)) {
            return false;
        }
        
        $normalizedPath = str_replace('\\', '/', $filePath);
        
        foreach ($excludePaths as $pattern) {
            if (empty($pattern)) continue;
            
            $normalizedPattern = str_replace('\\', '/', $pattern);
            
            // Check exact match
            if ($normalizedPath === $normalizedPattern || $filePath === $pattern) {
                return true;
            }
            
            // Simple glob matching
            $regexPattern = strtr(preg_quote($normalizedPattern, '/'), ['\*\*' => '.*', '\*' => '[^\/]*', '\?' => '.']);
            if (preg_match('/^' . $regexPattern . '$/', $normalizedPath) || preg_match('/^' . $regexPattern . '$/', $filePath)) {
                return true;
            }
            
            // Check if pattern appears in path
            $patternClean = rtrim($normalizedPattern, '/');
            if (!empty($patternClean) && (strpos($normalizedPath, $patternClean) !== false || strpos($filePath, $patternClean) !== false)) {
                // For directory patterns ending with /, check directory match
                if (substr($pattern, -1) === '/' || substr($normalizedPattern, -1) === '/') {
                    $pathParts = explode('/', $normalizedPath);
                    $patternParts = explode('/', $patternClean);
                    for ($i = 0; $i <= count($pathParts) - count($patternParts); $i++) {
                        if (array_slice($pathParts, $i, count($patternParts)) === $patternParts) {
                            return true;
                        }
                    }
                } else {
                    // For file patterns
                    if (strpos($normalizedPath, $patternClean) !== false || strpos($filePath, $patternClean) !== false) {
                        return true;
                    }
                }
            }
        }
        
        return false;
    }
    
    private function extractFilePath($errorContext) : ?string {
        // Prefer deepest useful frame - shared with file_context_reader.php.
        if (empty($errorContext)) {
            return null;
        }
        if (!function_exists('patcherly_shared_extract_file_path_from_log')) {
            require_once __DIR__ . '/lib/file_context_reader.php';
        }
        return patcherly_shared_extract_file_path_from_log((string) $errorContext);
    }

    private function sendGet($url, $headers = [], &$responseHeaders = null, &$statusCode = null) {
        $ch = curl_init($url);
        $h = [];
        foreach ($headers as $k => $v) { $h[] = $k . ': ' . $v; }
        if ($h) { curl_setopt($ch, CURLOPT_HTTPHEADER, $h); }
        curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
        curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, true);
        curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 2);
        // Uvicorn/Starlette emit lowercase header names; Node/Python clients are
        // case-insensitive, but this map is not - always store keys lowercased.
        curl_setopt($ch, CURLOPT_HEADERFUNCTION, function($ch, $header) use (&$responseHeaders) {
            $len = strlen($header);
            $header = explode(':', $header, 2);
            if (count($header) < 2) return $len;
            $responseHeaders[strtolower(trim($header[0]))] = trim($header[1]);
            return $len;
        });
        $response = curl_exec($ch);
        if(curl_errno($ch)) {
            echo 'cURL error: ' . curl_error($ch) . "\n";
            $response = false;
        }
        $statusCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);
        return $response;
    }
    
    private function verifyResponseHmac($method, $path, $body, $signature, $timestamp) {
        // HMAC verification is MANDATORY - always required, cannot be disabled
        // Reject if signature or timestamp headers are missing
        if (empty($signature) || empty($timestamp)) {
            echo "HMAC verification MANDATORY: Missing signature or timestamp headers - patch rejected\n";
            return false;
        }
        
        // Get HMAC secret from OAuth credentials
        $creds = $this->ensureFreshOAuth();
        $secret = $creds['hmac_secret'] ?? '';

        if (empty($secret)) {
            echo "HMAC verification MANDATORY: Secret not configured - patch rejected\n";
            return false;
        }
        
        // Verify timestamp (5 minute window)
        try {
            $ts = (int)$timestamp;
            $now = time();
            if (abs($now - $ts) > 300) {
                echo "Stale timestamp: " . abs($now - $ts) . " seconds old\n";
                return false;
            }
        } catch (Exception $e) {
            echo "Invalid timestamp format\n";
            return false;
        }
        
        // Compute expected signature
        $bodyStr = is_string($body) ? $body : '';
        $canonical = strtoupper($method) . "\n" . $path . "\n" . $timestamp . "\n" . $bodyStr;
        $expected = hash_hmac('sha256', $canonical, $secret);
        
        // Compare signatures (timing-safe)
        if (!hash_equals($expected, $signature)) {
            echo "HMAC signature verification failed\n";
            return false;
        }
        
        return true;
    }

    private function enqueue(array $payload) : void {
        $this->queueManager->enqueue($payload);
    }

    /** @var array<string,bool> in-flight guard for dashboard-approved apply poll */
    private $approvedApplyInFlight = [];

    /**
     * Single list poll for approved + applying + rolling_back (one GET / 30s).
     * Splits items by status into apply vs rollback handlers.
     */
    public function processApplyLifecyclePoll() : void {
        if (!$this->targetId) {
            return;
        }
        $listPath = PatcherlyApiPaths::NAMED_ERRORS_LIST;
        $listQuery = '?status=' . rawurlencode('approved,applying,rolling_back')
            . '&target_id=' . rawurlencode((string)$this->targetId) . '&limit=50';
        $url = $this->buildApiEndpoint($listPath . $listQuery);
        $reqHeaders = $this->buildAuthHeaders('GET', $listPath . $listQuery, '');
        if (!isset($reqHeaders['Authorization'])) {
            return;
        }
        $respHeaders = [];
        $httpCode = 0;
        $body = $this->sendGet($url, $reqHeaders, $respHeaders, $httpCode);
        $answer = $httpCode === 401 ? json_decode((string) $body, true) : null;
        if (is_array($answer) && ($answer['detail'] ?? '') === 'site_disabled') {
            $resume = $answer['resume'] ?? null;
            require_once __DIR__ . '/credential_store.php';
            patcherly_oauth_stop_calls(
                new PatcherlyCredentialStore($this->oauthCredFile),
                $this->oauthCreds['refresh_token'] ?? null,
                $resume
            );
            $this->oauthCreds = null;
            error_log($resume === 'pairing'
                ? '[patcherly] This site was disconnected from Patcherly. No more calls until you run `patcherly login`.'
                : '[patcherly] This site is disabled in Patcherly. Checking again in a day. After you enable it, restart the agent to resume at once.');
            return;
        }
        if ($body === false || $httpCode !== 200) {
            return;
        }
        $items = json_decode($body, true);
        if (!is_array($items)) {
            return;
        }
        $approvedItems = [];
        $rollbackItems = [];
        foreach ($items as $item) {
            if (!is_array($item)) {
                continue;
            }
            $st = isset($item['status']) ? (string)$item['status'] : '';
            if ($st === 'rolling_back') {
                $rollbackItems[] = $item;
            } elseif ($st === 'approved' || $st === 'applying') {
                $approvedItems[] = $item;
            }
        }
        if (!$this->isProtectionModeStandby()) {
            $this->processApprovedFixes($approvedItems);
        }
        $this->processRollingBackErrors($rollbackItems);
    }

    /**
     * Pick up dashboard-approved fixes (status approved/applying) and apply them.
     * Without this poll, manual approve from the dashboard stalls until a new log
     * line retriggers the auto_apply ingest pipeline.
     *
     * @param list<array<string,mixed>>|null $prefetchedItems when set (from
     *        processApplyLifecyclePoll), skips a second list GET.
     */
    public function processApprovedFixes($prefetchedItems = null) : void {
        if (!$this->targetId || $this->isProtectionModeStandby()) {
            return;
        }
        $items = is_array($prefetchedItems) ? $prefetchedItems : null;
        if ($items === null) {
            $listPath = PatcherlyApiPaths::NAMED_ERRORS_LIST;
            $listQuery = '?status=' . rawurlencode('approved,applying')
                . '&target_id=' . rawurlencode((string)$this->targetId) . '&limit=50';
            $url = $this->buildApiEndpoint($listPath . $listQuery);
            $reqHeaders = $this->buildAuthHeaders('GET', $listPath . $listQuery, '');
            $respHeaders = [];
            $httpCode = 0;
            $body = $this->sendGet($url, $reqHeaders, $respHeaders, $httpCode);
            if ($body === false || $httpCode !== 200) {
                return;
            }
            $decoded = json_decode($body, true);
            $items = is_array($decoded) ? $decoded : [];
        }
        foreach ($items as $item) {
            if (!is_array($item)) {
                continue;
            }
            $errorId = isset($item['id']) ? (string)$item['id'] : '';
            if ($errorId === '' || isset($this->approvedApplyInFlight[$errorId])) {
                continue;
            }
            $this->applyApprovedFixFromServer($errorId);
        }
    }

    /**
     * GET /fix → apply → POST /fix/apply-result for a dashboard-approved error.
     */
    private function applyApprovedFixFromServer(string $errorId) : void {
        $this->approvedApplyInFlight[$errorId] = true;
        try {
            $path3 = PatcherlyApiPaths::appPath('errors', $errorId, 'fix');
            $url = $this->buildApiEndpoint($path3);
            $reqHeaders = $this->buildAuthHeaders('GET', $path3, '');
            $responseHeaders = [];
            $fixHttpCode = 0;
            $r3 = $this->sendGet($url, $reqHeaders, $responseHeaders, $fixHttpCode);
            if ($this->handleProtectionModeHttp((int) $fixHttpCode, is_string($r3) ? $r3 : '')) {
                return;
            }
            if ($fixHttpCode < 200 || $fixHttpCode >= 300) {
                return;
            }
            $responseSignature = $responseHeaders['x-patcherly-signature'] ?? null;
            $responseTimestamp = $responseHeaders['x-patcherly-timestamp'] ?? null;
            if (!$this->verifyResponseHmac('GET', $path3, $r3, $responseSignature, $responseTimestamp)) {
                error_log('Patcherly: HMAC verification failed for approved fix ' . $errorId);
                return;
            }
            $data = $r3 ? json_decode($r3, true) : null;
            if (is_array($data) && !empty($data['suspicious'])) {
                $this->postRefusedApplyResult($errorId, self::SUSPICIOUS_REFUSAL_MSG, 'suspicious patch');
                return;
            }
            if (!is_array($data) || !isset($data['fix']) || !is_string($data['fix']) || trim($data['fix']) === '') {
                $emptyPayload = [
                    'success' => false,
                    'fix_path' => $this->logFile,
                    'message' => 'empty_fix',
                ];
                try {
                    [$applyRespBody, $applyStatus] = $this->sendSignedWithStatus(
                        'POST',
                        PatcherlyApiPaths::appPath('errors', $errorId, 'fix', 'apply-result'),
                        $emptyPayload
                    );
                    if ($applyStatus === 409) {
                        error_log("apply-result empty_fix returned 409 for {$errorId}");
                    }
                } catch (\Throwable $e) {
                    error_log('[patcherly] apply-result empty_fix failed: ' . $e->getMessage());
                }
                return;
            }
            // Fail-closed: missing/non-bool dry_run on /fix → treat as preview-only.
            $targetDryRun = (isset($data['dry_run']) && is_bool($data['dry_run']))
                ? $data['dry_run']
                : true;
            $applyResult = $this->applyFix($data['fix'], $errorId, $targetDryRun);
            $success = $applyResult['success'] ?? false;
            $postApplyResult = null;
            if ($success && !$targetDryRun) {
                try {
                    $postApplyResult = $this->maybeRunPostApply($errorId, $data);
                } catch (\Throwable $e) {
                    error_log('[patcherly] maybeRunPostApply raised: ' . $e->getMessage());
                    $postApplyResult = null;
                }
            }
            $applyPayload = [
                'success' => $success,
                'fix_path' => $this->logFile,
                'message' => $applyResult['message'] ?? ($success ? 'Fix passed local tests.' : 'Fix failed or rolled back.'),
            ];
            if (!empty($applyResult['reason'])) {
                $applyPayload['reason'] = $applyResult['reason'];
            }
            if ($targetDryRun) {
                $applyPayload['dry_run'] = true;
            }
            if (!empty($applyResult['backup_metadata']['backup_dir'])) {
                $applyPayload['backup_path'] = $applyResult['backup_metadata']['backup_dir'];
            }
            if (!empty($applyResult['backup_metadata']['files']) && is_array($applyResult['backup_metadata']['files'])) {
                $applyPayload['files_affected'] = array_values($applyResult['backup_metadata']['files']);
            } elseif (is_string($data['fix'] ?? null)) {
                $extracted = $this->extractFilesFromFix($data['fix']);
                if (!empty($extracted)) {
                    $applyPayload['files_affected'] = array_values($extracted);
                }
            }
            if ($postApplyResult !== null) {
                $applyPayload['post_apply'] = $postApplyResult;
            }
            [$applyRespBody, $applyStatus] = $this->sendSignedWithStatus(
                'POST',
                PatcherlyApiPaths::appPath('errors', $errorId, 'fix', 'apply-result'),
                $applyPayload
            );
            if ($applyStatus === 409) {
                $detail = '';
                $decoded = is_string($applyRespBody) ? json_decode($applyRespBody, true) : null;
                if (is_array($decoded) && isset($decoded['detail'])) {
                    $detail = (string)$decoded['detail'];
                }
                error_log("apply-result returned 409 for {$errorId}; server is canonical, not retrying. detail={$detail}");
                return;
            }
            $delayRaw = (string)getenv('PATCHERLY_POST_APPLY_TEST_DELAY_SEC');
            $delaySec = is_numeric($delayRaw) ? (float)$delayRaw : 0.0;
            if (
                $delaySec > 0
                && $postApplyResult !== null
                && !empty($postApplyResult['ran'])
                && empty($postApplyResult['dry_run'])
            ) {
                usleep((int)round($delaySec * 1_000_000));
            }
            $this->runTestsAndReport($errorId, $success);
        } catch (\Throwable $e) {
            error_log('Patcherly: applyApprovedFixFromServer raised for ' . $errorId . ': ' . $e->getMessage());
        } finally {
            unset($this->approvedApplyInFlight[$errorId]);
        }
    }

    /**
     * Pick up errors that the API has transitioned to ``rolling_back`` because
     * an operator clicked **Rollback** in the dashboard, restore the affected
     * files from the local pre-apply backup, and report the outcome to
     * ``POST /v1/errors/{id}/fix/rollback``. Without this poll, dashboard-
     * initiated rollback would stall server-side.
     */
    /**
     * @param list<array<string,mixed>>|null $prefetchedItems when set, skips list GET.
     */
    public function processRollingBackErrors($prefetchedItems = null) : void {
        if (!$this->targetId) {
            return; // nothing to scope by yet
        }

        $items = is_array($prefetchedItems) ? $prefetchedItems : null;
        if ($items === null) {
            $listPath = PatcherlyApiPaths::NAMED_ERRORS_LIST;
            $listQuery = '?status=rolling_back&target_id=' . rawurlencode((string)$this->targetId) . '&limit=50';
            $url = $this->buildApiEndpoint($listPath . $listQuery);
            $reqHeaders = $this->buildAuthHeaders('GET', $listPath . $listQuery, '');
            $respHeaders = [];
            $httpCode = 0;
            $body = $this->sendGet($url, $reqHeaders, $respHeaders, $httpCode);
            if ($body === false) {
                return;
            }
            if ($httpCode !== 200) {
                return;
            }
            $decoded = json_decode($body, true);
            $items = is_array($decoded) ? $decoded : [];
        }

        foreach ($items as $item) {
            if (!is_array($item)) continue;
            $errorId = isset($item['id']) ? (string)$item['id'] : '';
            if ($errorId === '') continue;

            $backupPath = isset($item['backup_path']) ? (string)$item['backup_path'] : '';
            $success = false;
            $message = '';
            try {
                if ($backupPath === '') {
                    $message = 'No backup_path on error; cannot restore.';
                } else {
                    $success = (bool)$this->backupManager->restoreBackup($backupPath);
                    $message = $success
                        ? 'Rollback restored files from backup.'
                        : 'Rollback restore failed; backup directory may be missing or tampered with.';
                }
            } catch (\Throwable $e) {
                error_log('Patcherly: restoreBackup raised for ' . $errorId . ': ' . $e->getMessage());
                $message = 'Restore raised: ' . $e->getMessage();
            }

            $payload = [
                'success' => (bool)$success,
                'backup_path' => $backupPath !== '' ? $backupPath : null,
                'message' => $message,
            ];
            $apiPath = PatcherlyApiPaths::appPath('errors', rawurlencode($errorId), 'fix', 'rollback');
            $resp = $this->sendSigned('POST', $apiPath, $payload);
            if ($resp === false || (is_int($resp) && ($resp < 200 || $resp >= 300))) {
                error_log('Patcherly: rollback report for ' . $errorId . ' returned ' . var_export($resp, true));
            }
        }
    }

    public function drainQueue() : void {
        if ($this->isProtectionModeStandby()) {
            return;
        }
        $this->queueManager->drainQueue(function($payload) {
            [$body, $code] = $this->sendSignedWithStatus('POST', PatcherlyApiPaths::NAMED_ERRORS_INGEST, $payload);

            if ($body === false && $code === 0) {
                return 'server_error';
            }
            if ($this->handleProtectionModeHttp((int) $code, is_string($body) ? $body : '')) {
                return 'server_error';
            }
            return QueueManager::classifyIngestStatus((int) $code);
        });
    }

    /**
     * Detect framework for ingest payload (code_framework). Used for AI template selection.
     * Runtime class_exists first; filesystem cues (artisan / composer / vendor) for the
     * standalone agent that does not bootstrap the customer app.
     *
     * @param string|null $hintPath Throw-site path (e.g. …/vendor/laravel/…) to infer app root.
     */
    private function detectFrameworkForIngest(?string $hintPath = null) : ?string {
        require_once __DIR__ . '/framework_detect.php';
        return patcherly_detect_php_framework($hintPath);
    }

    /**
     * Monitoring exclude floor when connector-status has not cached exclude_paths yet.
     * Must stay aligned with server DEFAULT_EXCLUDE_PATHS (non-WP).
     *
     * @return list<string>
     */
    private function defaultMonitoringExcludePaths() : array {
        return [
            '/vendor/',
            '/node_modules/',
            '**/vendor/**',
            '**/node_modules/**',
            '*.tmp',
            '/.git/',
            '/.svn/',
            '/.hg/',
            '.apr_backups/',
            '**/.apr_backups/**',
            'apr_queue.jsonl',
            'apr_ids.json',
            '.patcherly_backups/',
            '**/.patcherly_backups/**',
            'patcherly_queue.jsonl',
            'patcherly_ids.json',
        ];
    }

    /**
     * @return list<string>
     */
    private function effectiveExcludePaths() : array {
        if (!empty($this->excludePaths)) {
            return $this->excludePaths;
        }
        return $this->defaultMonitoringExcludePaths();
    }

    private function uuidv4() : string {
        $data = random_bytes(16);
        $data[6] = chr((ord($data[6]) & 0x0f) | 0x40);
        $data[8] = chr((ord($data[8]) & 0x3f) | 0x80);
        return vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(bin2hex($data), 4));
    }
}

/**
 * Local HTTP request handler for the optional file-content + local-approvals
 * server. Designed to be the entry point of PHP's built-in web server (SAPI
 * `cli-server`):
 *
 *   php -S 127.0.0.1:8083 connectors/php/patcherly_agent.php
 *
 * Under `cli-server` PHP dispatches every incoming request through this
 * script, populates `$_SERVER['REQUEST_URI']` / `$_SERVER['REQUEST_METHOD']`,
 * and handles socket accept / lifecycle. We deliberately do NOT use
 * `pcntl_fork()` / a hand-rolled socket server here -- that was the shape of
 * an older entry block that never opened a listener and left the
 * `/api/file-content` + `/local-approvals` routes unreachable in 1.45.x and
 * earlier (tracked in `_dev/security/semgrep/follow-ups.md`).
 *
 * The function does NOT enter under the plain `cli` SAPI (used for
 * simulate+drain runs of the agent) -- the gate at the bottom of this file
 * routes only `cli-server` requests through here.
 */
function patcherly_php_local_router() {
    $agent = new PHPAgent();
    $router = function() use ($agent) {
                $path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
                header('Content-Type: application/json');
                // Get server URL safely using reflection or method access
                $reflection = new ReflectionClass($agent);
                $serverUrlProp = $reflection->getProperty('serverUrl');
                $serverUrlProp->setAccessible(true);
                $serverUrl = $serverUrlProp->getValue($agent) ?: 'http://localhost:8000';
                
                /**
                 * Error IDs are short opaque tokens (uuid / hex / safe slugs).
                 * Reject anything that could affect URL structure or smuggle
                 * path segments before substituting into the upstream
                 * /v1/errors/{id}/(approve|reject-patch) URL.
                 */
                $approvalIdRe = '/^[A-Za-z0-9_-]{1,128}$/';

                /**
                 * Defence-in-depth file-read scope. Honours the same env var
                 * the Node connector uses (PATCHERLY_TARGET_ROOTS, path-separator
                 * delimited list). Falls back to cwd at startup so the connector
                 * cannot accidentally serve files outside the directory it was
                 * launched from even if the token is later compromised.
                 */
                $allowedRoots = array_values(array_filter(array_map(
                    function ($p) { $r = $p !== '' ? @realpath($p) : false; return $r === false ? null : $r; },
                    array_merge(
                        explode(PATH_SEPARATOR, getenv('PATCHERLY_TARGET_ROOTS') ?: ''),
                        [getcwd() ?: '.']
                    )
                )));
                $allowedRoots = array_values(array_unique($allowedRoots));

                $isPathWithinAllowedRoots = function (string $candidate) use ($allowedRoots) : bool {
                    if ($candidate === '') { return false; }
                    foreach ($allowedRoots as $root) {
                        if ($root === '' || $root === false) { continue; }
                        $rootWithSep = rtrim($root, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR;
                        if ($candidate === $root || strpos($candidate, $rootWithSep) === 0) {
                            return true;
                        }
                    }
                    return false;
                };

                /**
                 * Verify inbound local-approvals auth: Bearer + HMAC (same newline
                 * canonical as outbound API calls). Bearer alone is not enough.
                 * Returns true on success; sends 401/503 and returns false on failure.
                 *
                 * @param string $method HTTP method (GET/POST)
                 * @param string $path   Request path (e.g. /local-approvals)
                 * @param string $body   Raw request body (empty for GET)
                 */
                $requireBearerAndHmac = function (string $method, string $path, string $body = '') : bool {
                    require_once __DIR__ . '/credential_store.php';
                    $store = new PatcherlyCredentialStore();
                    $creds = $store->load();
                    if ($creds === null || empty($creds['access_token'])) {
                        http_response_code(503);
                        echo json_encode(['success' => false, 'error' => 'Service unavailable: connector not authenticated. Run `patcherly login`.']);
                        return false;
                    }
                    $expected = (string) $creds['access_token'];
                    $authHeader = $_SERVER['HTTP_AUTHORIZATION'] ?? '';
                    if (strncasecmp($authHeader, 'Bearer ', 7) !== 0) {
                        http_response_code(401);
                        echo json_encode(['success' => false, 'error' => 'Unauthorized: missing Bearer token']);
                        return false;
                    }
                    $provided = substr($authHeader, 7);
                    if (!hash_equals($expected, (string)$provided)) {
                        http_response_code(401);
                        echo json_encode(['success' => false, 'error' => 'Unauthorized: invalid Bearer token']);
                        return false;
                    }
                    $hmacSecret = (string) ($creds['hmac_secret'] ?? '');
                    if ($hmacSecret === '') {
                        http_response_code(401);
                        echo json_encode(['success' => false, 'error' => 'Unauthorized: HMAC secret not available']);
                        return false;
                    }
                    $signature = $_SERVER['HTTP_X_PATCHERLY_SIGNATURE'] ?? '';
                    $timestamp = $_SERVER['HTTP_X_PATCHERLY_TIMESTAMP'] ?? '';
                    if ($signature === '' || $timestamp === '') {
                        http_response_code(401);
                        echo json_encode(['success' => false, 'error' => 'Unauthorized: missing signature headers']);
                        return false;
                    }
                    if (!ctype_digit((string)$timestamp) || abs(time() - (int)$timestamp) > 300) {
                        http_response_code(401);
                        echo json_encode(['success' => false, 'error' => 'Unauthorized: timestamp expired']);
                        return false;
                    }
                    $canonical = strtoupper($method) . "\n" . $path . "\n" . $timestamp . "\n" . $body;
                    $expectedSig = hash_hmac('sha256', $canonical, $hmacSecret);
                    if (!hash_equals($expectedSig, (string)$signature)) {
                        http_response_code(401);
                        echo json_encode(['success' => false, 'error' => 'Unauthorized: invalid signature']);
                        return false;
                    }
                    return true;
                };

                // File content endpoint for AI analysis
                // SECURITY: HMAC contract matches Patcherly API outbound signing and
                // WordPress (X-Patcherly-Timestamp / X-Patcherly-Signature). Bearer is
                // not required — the central API stores only hashed access tokens and
                // cannot send Authorization on this callback; HMAC is the strongest
                // auth available for API→connector file-content.
                if ($path === PatcherlyApiPaths::CONNECTOR_CONTRACT_FILE_CONTENT && $_SERVER['REQUEST_METHOD']==='POST'){
                    require_once __DIR__ . '/credential_store.php';
                    $store = new PatcherlyCredentialStore();
                    $creds = $store->load();
                    $hmacSecret = is_array($creds) ? (string)($creds['hmac_secret'] ?? '') : '';
                    if ($hmacSecret === '') {
                        http_response_code(401);
                        echo json_encode(['success' => false, 'error' => 'Unauthorized: connector not paired']);
                        return;
                    }
                    $signature = $_SERVER['HTTP_X_PATCHERLY_SIGNATURE'] ?? '';
                    $timestamp = $_SERVER['HTTP_X_PATCHERLY_TIMESTAMP'] ?? '';
                    if ($signature === '' || $timestamp === '') {
                        http_response_code(401);
                        echo json_encode(['success' => false, 'error' => 'Unauthorized: missing signature headers']);
                        return;
                    }
                    if (!ctype_digit((string)$timestamp) || abs(time() - (int)$timestamp) > 300) {
                        http_response_code(401);
                        echo json_encode(['success' => false, 'error' => 'Unauthorized: timestamp expired']);
                        return;
                    }
                    $input = file_get_contents('php://input');
                    $canonical = "POST\n" . PatcherlyApiPaths::CONNECTOR_CONTRACT_FILE_CONTENT . "\n{$timestamp}\n{$input}";
                    $expected = hash_hmac('sha256', $canonical, $hmacSecret);
                    if (!hash_equals($expected, (string)$signature)) {
                        http_response_code(401);
                        echo json_encode(['success' => false, 'error' => 'Unauthorized: invalid signature']);
                        return;
                    }

                    $payload = json_decode($input, true);
                    
                    if (!$payload || !isset($payload['file_path'])) {
                        http_response_code(400);
                        echo json_encode(['success' => false, 'error' => 'Missing file_path']);
                        return;
                    }
                    if (!isset($payload['error_id']) || trim((string)$payload['error_id']) === '') {
                        http_response_code(400);
                        echo json_encode(['success' => false, 'error' => 'Missing error_id']);
                        return;
                    }
                    
                    $filePath = $payload['file_path'];
                    $lineNumber = $payload['line_number'] ?? null;
                    $contextLines = $payload['context_lines'] ?? 50;
                    
                    // Validate file path (prevent directory traversal)
                    $realPath = realpath($filePath);
                    if (!$realPath || !file_exists($realPath)) {
                        http_response_code(404);
                        echo json_encode(['success' => false, 'error' => 'File not found']);
                        return;
                    }

                    // Defence-in-depth: HMAC gate above stops external callers, but we
                    // still must not serve files outside cwd / PATCHERLY_TARGET_ROOTS.
                    if (!$isPathWithinAllowedRoots($realPath)) {
                        http_response_code(403);
                        echo json_encode(['success' => false, 'error' => 'File path is outside the connector project root']);
                        return;
                    }
                    
                    // Read file
                    $lines = file($realPath);
                    if ($lines === false) {
                        http_response_code(500);
                        echo json_encode(['success' => false, 'error' => 'Failed to read file']);
                        return;
                    }
                    
                    // Extract relevant lines
                    $totalLines = count($lines);
                    $startLine = 1;
                    $endLine = $totalLines;
                    
                    if ($lineNumber !== null) {
                        $startLine = max(1, $lineNumber - $contextLines);
                        $endLine = min($totalLines, $lineNumber + $contextLines);
                    }
                    
                    $content = implode('', array_slice($lines, $startLine - 1, $endLine - $startLine + 1));
                    
                    // Sanitize content
                    require_once __DIR__ . '/sanitizer.php';
                    $result = \Patcherly\Connector\Sanitizer::sanitizeSensitiveData($content);
                    
                    echo json_encode([
                        'success' => true,
                        'content' => $result['sanitized_content'],
                        'redacted_ranges' => \Patcherly\Connector\Sanitizer::toAbsoluteRanges($result['redacted_lines'], $startLine),
                        'start_line' => $startLine,
                        'end_line' => $endLine,
                        'total_lines' => $totalLines,
                        'file_path' => $filePath
                    ]);
                    return;
                }
                
                if ($path === '/local-approvals' && $_SERVER['REQUEST_METHOD']==='GET'){
                    if (!$requireBearerAndHmac('GET', '/local-approvals', '')) { return; }
                    $sendSigned = $reflection->getMethod('sendSigned');
                    $sendSigned->setAccessible(true);
                    $listPath = PatcherlyApiPaths::NAMED_ERRORS_LIST . '?status=awaiting_approval';
                    $resp = $sendSigned->invoke($agent, 'GET', $listPath);
                    echo is_string($resp) && $resp !== '' ? $resp : '[]';
                    return;
                }
                if (preg_match('#^/local-approvals/([^/]+)/(approve|reject-patch)$#', $path, $m)){
                    $rawBody = (string) file_get_contents('php://input');
                    if (!$requireBearerAndHmac('POST', $path, $rawBody)) { return; }
                    $id = $m[1]; $act = $m[2];
                    if (!preg_match($approvalIdRe, $id)) {
                        http_response_code(400);
                        echo json_encode(['error' => 'error_id must match ^[A-Za-z0-9_-]{1,128}$']);
                        return;
                    }
                    $sendSignedWithStatus = $reflection->getMethod('sendSignedWithStatus');
                    $sendSignedWithStatus->setAccessible(true);
                    $payload = [];
                    if ($act === 'reject-patch') {
                        $decoded = $rawBody !== '' ? json_decode($rawBody, true) : null;
                        $resolution = is_array($decoded) ? ($decoded['resolution'] ?? '') : '';
                        $allowed = ['manual_suggestion', 'manual_own', 'not_needed', 'patch_wrong', 'analysis_wrong', 'both_wrong'];
                        if (!in_array($resolution, $allowed, true)) {
                            http_response_code(400);
                            echo json_encode(['error' => 'resolution required: manual_suggestion, manual_own, not_needed, patch_wrong, analysis_wrong, or both_wrong']);
                            return;
                        }
                        $payload = ['resolution' => $resolution];
                    }
                    $apiPath = PatcherlyApiPaths::appPath('errors', rawurlencode($id), $act === 'reject-patch' ? 'reject-patch' : 'approve');
                    if ($act === 'approve') {
                        $apiPath .= '?approve_intent=manual';
                    }
                    [$resp, $code] = $sendSignedWithStatus->invoke($agent, 'POST', $apiPath, $payload);
                    http_response_code($code ?: 200);
                    echo is_string($resp) && $resp !== '' ? $resp : '{}';
                    return;
                }
                echo '[]';
    };
    $router();
}

/**
 * Entry-point dispatch.
 *
 *   - `cli-server` SAPI (i.e. invoked as `php -S 127.0.0.1:8083 patcherly_agent.php`)
 *     -> serve one HTTP request via patcherly_php_local_router(), then return
 *     so `php -S` can move on to the next connection. The router covers
 *     /api/file-content (Bearer token + project-root scope) and
 *     /local-approvals/{id}/(approve|reject-patch) (Bearer + HMAC + id regex).
 *
 *   - `cli` SAPI (i.e. plain `php patcherly_agent.php`) -> run the long-lived
 *     poll loop: discover API URL, tail the application log file, send
 *     detected errors to Patcherly, and pick up dashboard-initiated rollbacks.
 *     The loop polls every 5s (`monitorLogs()` internal `sleep(5)`); see
 *     Option B in help/connectors/php.md for the embedded-in-app variant.
 *     Requires prior `patcherly login` (OAuth Device Authorization Grant).
 */
if (php_sapi_name() === 'cli-server') {
    patcherly_php_local_router();
    return;
}

// `PATCHERLY_AGENT_NOAUTORUN=1` suppresses the auto-bootstrap when this file
// is `require_once`-ed from a test harness - mirrors Python's `__main__`
// idiom so connectors/php/tests/*.php can load the agent class without also
// kicking off `monitorLogs()` / discovery side-effects.
if (php_sapi_name() === 'cli' && !getenv('PATCHERLY_AGENT_NOAUTORUN')) {
    $agent = new PHPAgent();
    $agent->monitorLogs();
}

?>
