<?php declare(strict_types=1);

namespace Lockout\Stdlib;

use Doctrine\DBAL\Connection;
use Laminas\Log\LoggerInterface;
use Omeka\Settings\Settings;

/**
 * Limit the failed login attempts by ip.
 *
 * Used by the login controller of the module and by other modules that manage
 * their own login form or api.
 */
class Lockout
{
    /**
     * @var Settings
     */
    protected $settings;

    /**
     * @var Connection
     */
    protected $connection;

    /**
     * @var \Omeka\Stdlib\ClientIp|\Common\Stdlib\ClientIp|null
     */
    protected $clientIp;

    /**
     * @var LoggerInterface
     */
    protected $logger;

    /**
     * @var callable|null
     */
    protected $sendEmail;

    public function __construct(
        Settings $settings,
        Connection $connection,
        $clientIp,
        LoggerInterface $logger,
        ?callable $sendEmail
    ) {
        $this->settings = $settings;
        $this->connection = $connection;
        $this->clientIp = $clientIp;
        $this->logger = $logger;
        $this->sendEmail = $sendEmail;
    }

    /**
     * Check if the ip of the client is locked out, after cleaning old ones.
     */
    public function isLockout(): bool
    {
        $this->cleanupLockout();
        $ip = $this->getAddress();
        // Whitelisted ips are never locked out (statistics and notifications
        // are still counted in updateLockout, but the form must stay open).
        if ($this->isIpWhitelisted($ip)) {
            return false;
        }
        $lockouts = $this->settings->get('lockout_lockouts', []);
        return isset($lockouts[$ip]) && time() < $lockouts[$ip];
    }

    /**
     * Reset the lockout of the ip of the client after a successful login.
     */
    public function resetLockout(): void
    {
        $ip = $this->getAddress();
        $this->withSettingsLock(['lockout_lockouts'], function () use ($ip): void {
            $lockouts = $this->settings->get('lockout_lockouts', []);
            if (!isset($lockouts[$ip])) {
                return;
            }
            unset($lockouts[$ip]);
            $this->settings->set('lockout_lockouts', $lockouts);
        });
    }

    /**
     * Count a failed attempt for the ip of the client and lock it out if
     * needed.
     *
     * Concurrent failed attempts from the same ip can race on the shared
     * setting rows, so the whole read-modify-write is wrapped in a transaction
     * with row-level locks on the lockout settings.
     *
     * Retries and statistics are counted and notified for whitelisted ips too,
     * but they are never locked out.
     */
    public function updateLockout(string $user): void
    {
        // The notifications may contact a slow smtp, so run them outside the
        // row-level lock.
        $triggeredLockout = false;
        $this->withSettingsLock(
            ['lockout_lockouts', 'lockout_valids', 'lockout_retries', 'lockout_lockouts_total'],
            function () use ($user, &$triggeredLockout): void {
                $triggeredLockout = $this->doUpdateLockout($user);
            }
        );
        if ($triggeredLockout) {
            $this->notifyLockout($user);
        }
    }

    /**
     * Get the warning for the remaining attempts, or false when locked out.
     *
     * @return string|bool If string, this is a warning. If true, login is
     * allowed, else login is forbidden.
     */
    public function checkLimitLogin()
    {
        if ($this->isIpWhitelisted()) {
            return true;
        }
        if ($this->isLockout()) {
            return false;
        }
        return $this->warnRemainingAttempts();
    }

    /**
     * Get the error message for a locked out ip.
     */
    public function errorMsg(): string
    {
        $now = time();
        $ip = $this->getAddress();
        $lockouts = $this->settings->get('lockout_lockouts', []);

        $msg = 'Error: Too many failed login attempts.'; // @translate
        $msg .= ' ';

        if (!isset($lockouts[$ip]) || $now >= $lockouts[$ip]) {
            $msg .= 'Please try again later.'; // @translate
        } else {
            $when = ceil(($lockouts[$ip] - $now) / 60);
            if ($when > 60) {
                $when = ceil($when / 60);
                $msg .= $when <= 1
                    ? sprintf('Please try again in %d hour.', $when) // @translate
                    : sprintf('Please try again in %d hours.', $when); // @translate
            } else {
                $msg .= $when <= 1
                    ? sprintf('Please try again in %d minute.', $when) // @translate
                    : sprintf('Please try again in %d minutes.', $when); // @translate
            }
        }

        return $msg;
    }

    /**
     * Get the ip of the client, even behind a reverse proxy.
     *
     * The ip is used to lock out, so the proxy headers are ignored when no
     * trusted proxy is set in the main settings.
     */
    public function getAddress(): string
    {
        // The service is missing while the module Common is not upgraded.
        if (!$this->clientIp) {
            return (string) ($_SERVER['REMOTE_ADDR'] ?? '');
        }
        return $this->clientIp->getIp(null, null, true);
    }

    /**
     * Clean up old lockouts and retries, and save supplied arrays.
     */
    protected function cleanupLockout(?array $retries = null, ?array $lockouts = null, ?array $valids = null): void
    {
        $now = time();
        $originalLockouts = $this->settings->get('lockout_lockouts', []);
        if ($lockouts === null) {
            $lockouts = $originalLockouts;
        }

        foreach ($lockouts as $ip => $lockout) {
            if ($lockout <= $now) {
                unset($lockouts[$ip]);
            }
        }
        if ($lockouts !== $originalLockouts) {
            $this->settings->set('lockout_lockouts', $lockouts);
        }

        // Remove retries that are no longer valid.
        $originalValids = $this->settings->get('lockout_valids', []);
        $originalRetries = $this->settings->get('lockout_retries', []);
        if ($valids === null) {
            $valids = $originalValids;
        }
        if ($retries === null) {
            $retries = $originalRetries;
        }

        foreach ($valids as $ip => $lockout) {
            if ($lockout <= $now) {
                unset($valids[$ip]);
                unset($retries[$ip]);
            }
        }

        // Go through retries directly, if for some reason they've gone out of
        // sync.
        foreach (array_keys($retries) as $ip) {
            if (!isset($valids[$ip])) {
                unset($retries[$ip]);
            }
        }

        if ($valids !== $originalValids) {
            $this->settings->set('lockout_valids', $valids);
        }
        if ($retries !== $originalRetries) {
            $this->settings->set('lockout_retries', $retries);
        }
    }

    /**
     * Returns true when a lockout has just been triggered so the caller can run
     * notifications outside the shared row lock.
     */
    protected function doUpdateLockout(string $user): bool
    {
        $now = time();
        $ip = $this->getAddress();

        // If currently locked-out, do not add to retries.
        $lockouts = $this->settings->get('lockout_lockouts', []);
        if (isset($lockouts[$ip]) && $now < $lockouts[$ip]) {
            return false;
        }

        $valids = $this->settings->get('lockout_valids', []);
        $retries = $this->settings->get('lockout_retries', []);

        if (isset($retries[$ip]) && isset($valids[$ip]) && $now < $valids[$ip]) {
            ++$retries[$ip];
        } else {
            $retries[$ip] = 1;
        }
        $valids[$ip] = $now + $this->settingInt('lockout_valid_duration', 43200);

        $allowedRetries = $this->settingInt('lockout_allowed_retries', 4);
        if ($retries[$ip] % $allowedRetries !== 0) {
            // Not lockout (yet!). Do housecleaning (which also saves
            // retry/valid values).
            $this->cleanupLockout($retries, null, $valids);
            return false;
        }

        $whitelisted = $this->isIpWhitelisted($ip);
        $retriesLong = $allowedRetries * $this->settingInt('lockout_allowed_lockouts', 4);
        $this->logger->notice(
            'Lockout: ip {ip}, user "{user}", retries {retries}, whitelisted {whitelisted}', // @translate
            [
                'ip' => $ip,
                'user' => mb_substr($user, 0, 190),
                'retries' => $retries[$ip],
                'whitelisted' => $whitelisted ? 'yes' : 'no',
            ]
        );

        if ($whitelisted) {
            if ($retries[$ip] >= $retriesLong) {
                unset($retries[$ip]);
                unset($valids[$ip]);
            }
        } elseif ($retries[$ip] >= $retriesLong) {
            // Long lockout.
            $lockouts[$ip] = $now + $this->settingInt('lockout_long_duration', 86400);
            unset($retries[$ip]);
            unset($valids[$ip]);
        } else {
            $lockouts[$ip] = $now + $this->settingInt('lockout_lockout_duration', 1200);
        }

        $this->cleanupLockout($retries, $lockouts, $valids);

        // Coerce to int to recover from rows that might have drifted to other
        // scalar types across upgrades.
        $total = (int) $this->settings->get('lockout_lockouts_total', 0);
        $this->settings->set('lockout_lockouts_total', ++$total);

        return true;
    }

    protected function isIpWhitelisted(?string $ip = null): bool
    {
        return in_array($ip ?? $this->getAddress(), (array) $this->settings->get('lockout_whitelist', []), true);
    }

    /**
     * Read an integer setting with a strictly positive fallback.
     *
     * Lockout durations and counters are used in modulos and as time offsets; a
     * stored 0/null would silently break the algorithm.
     */
    protected function settingInt(string $name, int $default): int
    {
        $value = (int) $this->settings->get($name);
        return $value > 0 ? $value : $default;
    }

    /**
     * Run a callback with row-level locks on the given setting rows.
     */
    protected function withSettingsLock(array $settingNames, callable $fn): void
    {
        // Ensure every listed row exists so SELECT ... FOR UPDATE actually
        // locks something even on a fresh install before the first set().
        $names = array_values(array_unique($settingNames));
        sort($names);
        foreach ($names as $name) {
            // Integer counters need a scalar seed; every other lockout_*
            // setting is an array. The column is typed json_array.
            $seed = substr($name, -6) === '_total' ? '0' : '[]';
            $this->connection->executeStatement(
                'INSERT IGNORE INTO setting (id, value) VALUES (?, ?)',
                [$name, $seed]
            );
        }

        $this->connection->beginTransaction();
        try {
            $placeholders = implode(',', array_fill(0, count($names), '?'));
            $this->connection->executeQuery(
                "SELECT id FROM setting WHERE id IN ($placeholders) FOR UPDATE",
                $names
            );
            $fn();
            $this->connection->commit();
        } catch (\Throwable $e) {
            if ($this->connection->isTransactionActive()) {
                $this->connection->rollBack();
            }
            throw $e;
        }
    }

    protected function warnRemainingAttempts(): string
    {
        $now = time();
        $ip = $this->getAddress();

        $retries = $this->settings->get('lockout_retries', []);
        $valids = $this->settings->get('lockout_valids', []);

        if (!isset($retries[$ip]) || !isset($valids[$ip]) || $now > $valids[$ip]) {
            return '';
        }
        $allowedRetries = $this->settingInt('lockout_allowed_retries', 4);
        // Already been locked out for these retries.
        if (($retries[$ip] % $allowedRetries) == 0) {
            return '';
        }

        $remaining = max($allowedRetries - ($retries[$ip] % $allowedRetries), 0);
        return $remaining <= 1
            ? sprintf('%d attempt remaining.', $remaining) // @translate
            : sprintf('%d attempts remaining.', $remaining); // @translate
    }

    protected function notifyLockout(string $user): void
    {
        foreach ($this->settings->get('lockout_lockout_notify', []) ?: [] as $mode) {
            switch ($mode) {
                case 'log':
                    $this->notifyLog($user);
                    break;
                case 'email':
                    $this->notifyEmail($user);
                    break;
            }
        }
    }

    protected function notifyLog(string $user): void
    {
        $ip = $this->getAddress();
        // Truncate to keep the serialized blob bounded against attacker-fed
        // identifiers.
        $user = mb_substr($user, 0, 190);

        $logs = $this->settings->get('lockout_logs', []);
        if (!is_array($logs)) {
            $logs = [];
        }

        if (isset($logs[$ip][$user])) {
            ++$logs[$ip][$user];
        } else {
            $logs[$ip][$user] = 1;
        }

        // Bound total memory: keep at most 1000 IPs and 50 distinct users per
        // IP. Drop the entries with the lowest count first.
        $maxIps = 1000;
        $maxUsersPerIp = 50;
        if (count($logs[$ip]) > $maxUsersPerIp) {
            asort($logs[$ip]);
            $logs[$ip] = array_slice($logs[$ip], -$maxUsersPerIp, null, true);
        }
        if (count($logs) > $maxIps) {
            // Drop the oldest IPs (PHP arrays preserve insertion order).
            $logs = array_slice($logs, -$maxIps, null, true);
        }

        $this->settings->set('lockout_logs', $logs);
    }

    protected function notifyEmail(string $user): void
    {
        $ip = $this->getAddress();
        $whitelisted = $this->isIpWhitelisted($ip);

        $retries = $this->settings->get('lockout_retries', []);

        $allowedRetries = $this->settingInt('lockout_allowed_retries', 4);
        $notifyAfter = $this->settingInt('lockout_notify_email_after', 1);

        // Check if we are at the right number to do notification.
        if (isset($retries[$ip])
            && (intdiv($retries[$ip], $allowedRetries) % $notifyAfter) != 0
        ) {
            return;
        }

        if (!isset($retries[$ip])) {
            // Longer lockout.
            $allowedLockouts = $this->settingInt('lockout_allowed_lockouts', 4);
            $count = $allowedRetries * $allowedLockouts;
            $lockouts = $allowedLockouts;
            $time = (int) round($this->settingInt('lockout_long_duration', 86400) / 3600);
            $when = $time <= 1
                ? sprintf('%d hour', $time) // @translate
                : sprintf('%d hours', $time); // @translate
        } else {
            $count = $retries[$ip];
            $lockouts = intdiv($count, $allowedRetries);
            $time = (int) round($this->settingInt('lockout_lockout_duration', 1200) / 60);
            $when = $time <= 1
                ? sprintf('%d minute', $time) // @translate
                : sprintf('%d minutes', $time); // @translate
        }

        $serverName = $_SERVER['SERVER_NAME'] ?? '';
        $serverAddr = $_SERVER['SERVER_ADDR'] ?? '';
        if ($serverName !== '') {
            $site = $serverName;
        } elseif ($serverAddr !== '') {
            $site = sprintf('Server (%s)', $serverAddr); // @translate
        } else {
            $site = $this->settings->get('installation_title')
                ?: 'Omeka S'; // @translate
        }
        $subject = $whitelisted
            ? sprintf('[%s] Failed login attempts from whitelisted IP.', $site) // @translate
            : sprintf('[%s] Too many failed login attempts.', $site); // @translate

        $body = sprintf('%d failed login attempts (%d lockout(s)) from IP: %s.', // @translate
            $count, $lockouts, $ip) . "\r\n\r\n";
        if ($user !== '') {
            $body .= sprintf('Last user attempted: %s.', $user) // @translate
                . "\r\n\r\n";
        }
        $body .= $whitelisted
            ? 'IP was not blocked because of whitelist.' // @translate
            : sprintf('IP was blocked for %s.', $when); // @translate

        // The plugin is missing while the module Common is not upgraded.
        if (!$this->sendEmail) {
            $this->logger->err('Lockout notification email not sent: the module Common is not available.'); // @translate
            return;
        }

        // The sender is the no-reply email of the module EasyAdmin, else the
        // administrator. The spam check is skipped: the body contains the user
        // name attempted, so an attacker could prevent the notification. A
        // failure is logged and never breaks the login flow.
        $adminEmail = $this->settings->get('administrator_email');
        $adminName = $this->settings->get('administrator_name')
            ?: $this->settings->get('easyadmin_administrator_name');
        ($this->sendEmail)($body, $subject, [$adminEmail => (string) $adminName], null, null, null, null, false);
    }
}
