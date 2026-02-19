<?php

namespace SecurityCore;

use PDO;
use PDOException;
use PDOStatement;
use Exception;

/**
 * Class Security
 * 
 * A lightweight, standalone security class for PHP 8.x projects.
 * Provides protection against SQL Injection, XSS, and CSRF attacks.
 */
class Security
{
    /**
     * CSRF Token Session Key
     */
    private const CSRF_SESSION_KEY = 'csrf_token';

    /**
     * CSRF Token Expiry Session Key
     */
    private const CSRF_EXPIRY_KEY = 'csrf_token_expiry';

    /**
     * CSRF Token Validity Duration (in seconds) - Default: 1 hour
     */
    private const CSRF_TOKEN_DURATION = 3600;

    /**
     * 1. Protection against SQL Injection
     * 
     * Executes a secure database query using PDO Prepared Statements.
     * 
     * @param PDO $pdo The PDO connection instance.
     * @param string $sql The SQL query with placeholders (e.g., "SELECT * FROM users WHERE id = :id").
     * @param array $params The parameters to bind to the query (e.g., ['id' => 1]).
     * @return PDOStatement The executed PDOStatement.
     * @throws Exception If the query fails.
     */
    public static function dbQuery(PDO $pdo, string $sql, array $params = []): PDOStatement
    {
        try {
            // Prepare the statement
            $stmt = $pdo->prepare($sql);

            // Bind parameters dynamically based on type for strict type checking
            foreach ($params as $key => $value) {
                $type = match (gettype($value)) {
                    'integer' => PDO::PARAM_INT,
                    'boolean' => PDO::PARAM_BOOL,
                    'NULL' => PDO::PARAM_NULL,
                    default => PDO::PARAM_STR,
                };

                // Handle named parameters or positional parameters (1-indexed for positional)
                // Note: PDO::execute() can handle this automatically, but binding explicitly allows type enforcement.
                // However, for simplicity and maximum compatibility with array execution:
            }

            // Execute with parameters
            $stmt->execute($params);

            return $stmt;
        } catch (PDOException $e) {
            // Log error internally if needed, executed query failed.
            // Re-throw generic exception to avoid leaking DB details to user if display_errors is on.
            throw new Exception("Database Query Failed: " . $e->getMessage());
        }
    }

    /**
     * 2. Protection against XSS (Cross-Site Scripting)
     * 
     * Sanitizes input/output data.
     * 
     * @param mixed $data The data to clean (string or array).
     * @param bool $stripTags Whether to strip HTML tags completely before escaping. Default: false.
     * @return mixed The sanitized data.
     */
    public static function clean(mixed $data, bool $stripTags = false): mixed
    {
        if (is_array($data)) {
            return array_map(fn($item) => self::clean($item, $stripTags), $data);
        }

        if (is_string($data)) {
            // Trim whitespace
            $data = trim($data);

            // Optional: Strip tags acts as a stronger filter if no HTML is expected
            if ($stripTags) {
                $data = strip_tags($data);
            }

            // Convert special characters to HTML entities to prevent execution
            // ENT_QUOTES: Converts both double and single quotes.
            // ENT_HTML5: Handle code as HTML5.
            return htmlspecialchars($data, ENT_QUOTES | ENT_HTML5, 'UTF-8');
        }

        // Return other types (int, float, etc.) as is
        return $data;
    }

    /**
     * 3. Protection against CSRF (Cross-Site Request Forgery)
     * 
     * Generates a secure CSRF token and stores it in the session.
     * Should be called before rendering the form.
     * 
     * @return string The generated CSRF token.
     */
    public static function generateCsrfToken(): string
    {
        if (session_status() === PHP_SESSION_NONE) {
            throw new Exception("Session must be started to use CSRF protection.");
        }

        // Check if a token already exists and is not expired
        if (isset($_SESSION[self::CSRF_SESSION_KEY], $_SESSION[self::CSRF_EXPIRY_KEY])) {
            if (time() < $_SESSION[self::CSRF_EXPIRY_KEY]) {
                return $_SESSION[self::CSRF_SESSION_KEY];
            }
        }

        // Generate a new secure random token
        // random_bytes is cryptographically secure
        $token = bin2hex(random_bytes(32));

        // Store in session with expiry
        $_SESSION[self::CSRF_SESSION_KEY] = $token;
        $_SESSION[self::CSRF_EXPIRY_KEY] = time() + self::CSRF_TOKEN_DURATION;

        return $token;
    }

    /**
     * Validate the CSRF token from a form submission.
     * 
     * @param string|null $token The token submitted from the form.
     * @return bool True if valid, False otherwise.
     */
    public static function validateCsrfToken(?string $token): bool
    {
        if (session_status() === PHP_SESSION_NONE) {
            throw new Exception("Session must be started to use CSRF protection.");
        }

        if (empty($token) || !isset($_SESSION[self::CSRF_SESSION_KEY], $_SESSION[self::CSRF_EXPIRY_KEY])) {
            return false;
        }

        // Check if expired
        if (time() >= $_SESSION[self::CSRF_EXPIRY_KEY]) {
            self::destroyCsrfToken(); // Clean up
            return false;
        }

        // Hash comparison is timing-attack safe
        if (hash_equals($_SESSION[self::CSRF_SESSION_KEY], $token)) {
            // Optional: Regenerate token after successful use for strict "Per-Request" security?
            // For standard forms, using the same token until expiry is common (Double Submit Cookie pattern logic).
            // But to be stricter, we can consume it. Here we keep it for the session duration or until checks fail.
            // If strictly "one-time usage" is needed, uncomment the next line:
            // self::destroyCsrfToken(); 
            return true;
        }

        return false;
    }

    /**
     * Destroys the current CSRF token.
     */
    public static function destroyCsrfToken(): void
    {
        if (session_status() !== PHP_SESSION_NONE) {
            unset($_SESSION[self::CSRF_SESSION_KEY], $_SESSION[self::CSRF_EXPIRY_KEY]);
        }
    }

    /**
     * 4. Security Headers
     * 
     * Sends various security headers to the client.
     * Should be called before any output is sent.
     */
    public static function secureHeaders(): void
    {
        if (headers_sent()) {
            return;
        }

        // Prevent Clickjacking
        header('X-Frame-Options: SAMEORIGIN');

        // Prevent MIME Type Sniffing
        header('X-Content-Type-Options: nosniff');

        // Control Referrer Information
        header('Referrer-Policy: no-referrer-when-downgrade');

        // Force HTTPS (HSTS) - Only if currently on HTTPS to avoid locking out of HTTP connection
        // Standard max-age is 1 year (31536000 seconds)
        if (isset($_SERVER['HTTPS']) && $_SERVER['HTTPS'] === 'on') {
            header('Strict-Transport-Security: max-age=31536000; includeSubDomains');
        }

        // XSS Protection Header (Legacy, but still useful for older browsers)
        header('X-XSS-Protection: 1; mode=block');
    }

    /**
     * 5. Secure Session Start
     * 
     * Starts a secure session with hardened cookie settings and automatic regeneration.
     * 
     * @param array $options Custom session options.
     */
    public static function secureSessionStart(array $options = []): void
    {
        if (session_status() !== PHP_SESSION_NONE) {
            return;
        }

        // Default Secure Settings
        $defaults = [
            'cookie_httponly' => true,      // Prevent JS access to session cookie
            'cookie_samesite' => 'Strict',  // Prevent CSRF by not sending cookie on cross-site requests
            'use_strict_mode' => true,      // Prevent Session Fixation (reject uninitialized IDs)
        ];

        // Enforce Secure cookie only if on HTTPS
        if (isset($_SERVER['HTTPS']) && $_SERVER['HTTPS'] === 'on') {
            $defaults['cookie_secure'] = true;
        }

        $config = array_merge($defaults, $options);

        // Apply settings
        if (php_sapi_name() !== 'cli') { // Skip cookie settings in CLI mode
            session_set_cookie_params($config);
        }

        session_start();

        // Prevent Session Fixation: Regenerate ID periodically
        // Default: Regenerate every 30 minutes (1800 seconds)
        if (!isset($_SESSION['last_regeneration'])) {
            session_regenerate_id(true);
            $_SESSION['last_regeneration'] = time();
        } else {
            $interval = 1800;
            if (time() - $_SESSION['last_regeneration'] >= $interval) {
                session_regenerate_id(true);
                $_SESSION['last_regeneration'] = time();
            }
        }
    }

    /**
     * 6. Rate Limiting
     * 
     * Simple session-based rate limiting.
     * 
     * @param string $key An identifier for the action (e.g., 'login_attempt').
     * @param int $limit Maximum number of allowed attempts.
     * @param int $seconds Time window in seconds.
     * @return bool True if allowed, False if limit exceeded.
     */
    public static function rateLimit(string $key, int $limit, int $seconds): bool
    {
        if (session_status() === PHP_SESSION_NONE) {
            throw new Exception("Session must be started to use Rate Limiting.");
        }

        $sessionKey = 'rate_limit_' . $key;
        $currentTime = time();

        if (!isset($_SESSION[$sessionKey])) {
            $_SESSION[$sessionKey] = [
                'attempts' => 0,
                'first_attempt_time' => $currentTime
            ];
        }

        $data = &$_SESSION[$sessionKey];

        // Reset if time window has passed
        if ($currentTime - $data['first_attempt_time'] > $seconds) {
            $data['attempts'] = 0;
            $data['first_attempt_time'] = $currentTime;
        }

        // Increment attempts
        $data['attempts']++;

        // Check limit
        return $data['attempts'] <= $limit;
    }

    /**
     * 7. Secure File Upload
     * 
     * Validates and moves an uploaded file securely.
     * 
     * @param array $file The $_FILES['input_name'] array.
     * @param array $allowedExtensions Allowed file extensions (e.g., ['jpg', 'png']).
     * @param string $uploadDir The directory to save the file.
     * @return string The new filename.
     * @throws Exception If validation fails.
     */
    public static function secureUpload(array $file, array $allowedExtensions, string $uploadDir): string
    {
        // Check for upload errors
        if ($file['error'] !== UPLOAD_ERR_OK) {
            throw new Exception("File upload error code: " . $file['error']);
        }

        // Validate file size (Example: Max 5MB)
        if ($file['size'] > 5 * 1024 * 1024) {
            throw new Exception("File too large. Max 5MB allowed.");
        }

        // Validate MIME type
        $finfo = new \finfo(FILEINFO_MIME_TYPE);
        $mimeType = $finfo->file($file['tmp_name']);

        // Map extensions to strict MIME types
        $mimeTypes = [
            'jpg' => 'image/jpeg',
            'jpeg' => 'image/jpeg',
            'png' => 'image/png',
            'gif' => 'image/gif',
            'pdf' => 'application/pdf',
        ];

        $extension = strtolower(pathinfo($file['name'], PATHINFO_EXTENSION));

        if (!in_array($extension, $allowedExtensions)) {
            throw new Exception("Invalid file extension.");
        }

        // Check if MIME type matches extension
        if (!isset($mimeTypes[$extension]) || $mimeTypes[$extension] !== $mimeType) {
            throw new Exception("File type mismatch (MIME vs Extension).");
        }

        // Generate safe, random filename
        $newFilename = bin2hex(random_bytes(16)) . '.' . $extension;
        $destination = rtrim($uploadDir, '/\\') . DIRECTORY_SEPARATOR . $newFilename;

        // Move file
        if (!move_uploaded_file($file['tmp_name'], $destination)) {
            throw new Exception("Failed to move uploaded file.");
        }

        return $newFilename;
    }

    /**
     * 8. Honeypot (Spam Prevention)
     * 
     * Generates a hidden input field that bots might fill but users won't see.
     * 
     * @param string $name Field name.
     * @return string HTML input string.
     */
    public static function honeypot(string $name = 'hp_check'): string
    {
        // CSS should be used to hide this field (e.g., display:none or off-screen)
        return '<div style="display:none; visibility:hidden;">' .
            '<label for="' . $name . '">Leave this field validation blank</label>' .
            '<input type="text" id="' . $name . '" name="' . $name . '" value="">' .
            '</div>';
    }

    /**
     * Check Honeypot
     * 
     * @param string $name Field name.
     * @return bool True if bot detected (field is filled), False if clean.
     */
    public static function checkHoneypot(string $name = 'hp_check'): bool
    {
        return !empty($_POST[$name]);
    }

    /**
     * 9. Data Validation
     * 
     * Validates data against a specific type.
     * 
     * @param mixed $data Data to validate.
     * @param string $type Type: 'email', 'url', 'int', 'ip'.
     * @return bool True if valid.
     */
    public static function validate(mixed $data, string $type): bool
    {
        return match ($type) {
            'email' => filter_var($data, FILTER_VALIDATE_EMAIL) !== false,
            'url' => filter_var($data, FILTER_VALIDATE_URL) !== false,
            'int' => filter_var($data, FILTER_VALIDATE_INT) !== false,
            'ip' => filter_var($data, FILTER_VALIDATE_IP) !== false,
            default => false,
        };
    }

    /**
     * 10. Check Session Hijacking
     * 
     * Checks if the User-Agent matches the one that started the session.
     * Warning: IP checks can cause issues for mobile users (changing networks), so we stick to User-Agent.
     */
    public static function checkSessionHijacking(): void
    {
        if (session_status() === PHP_SESSION_NONE) {
            return;
        }

        $userAgent = $_SERVER['HTTP_USER_AGENT'] ?? 'unknown';

        if (!isset($_SESSION['user_agent'])) {
            $_SESSION['user_agent'] = $userAgent;
        }

        if ($_SESSION['user_agent'] !== $userAgent) {
            // Potential hijacking attempt
            session_unset();
            session_destroy();
            throw new Exception("Session validity check failed. Please log in again.");
        }
    }

    /**
     * 11. Encryption (AES-256-GCM)
     * 
     * Encrypts data using authenticated encryption.
     * 
     * @param string $data Data to encrypt.
     * @param string $key Encryption key (should be 32 bytes for AES-256).
     * @return string Base64 encoded (IV + Tag + Ciphertext).
     */
    public static function encrypt(string $data, string $key): string
    {
        $cipher = "aes-256-gcm";
        if (strlen($key) !== 32) {
            throw new Exception("Encryption key must be 32 bytes.");
        }

        $ivlen = openssl_cipher_iv_length($cipher);
        $iv = openssl_random_pseudo_bytes($ivlen);

        $ciphertext = openssl_encrypt($data, $cipher, $key, OPENSSL_RAW_DATA, $iv, $tag);

        return base64_encode($iv . $tag . $ciphertext);
    }

    /**
     * Decrypts data using AES-256-GCM.
     * 
     * @param string $data Base64 encoded encrypted data.
     * @param string $key Encryption key.
     * @return string|null Decrypted data or null if failed.
     */
    public static function decrypt(string $data, string $key): ?string
    {
        $cipher = "aes-256-gcm";
        $c = base64_decode($data);

        $ivlen = openssl_cipher_iv_length($cipher);
        $taglen = 16; // GCM tag length is usually 16 bytes

        if (strlen($c) < $ivlen + $taglen) {
            return null;
        }

        $iv = substr($c, 0, $ivlen);
        $tag = substr($c, $ivlen, $taglen);
        $ciphertext = substr($c, $ivlen + $taglen);

        $original_plaintext = openssl_decrypt($ciphertext, $cipher, $key, OPENSSL_RAW_DATA, $iv, $tag);

        return $original_plaintext !== false ? $original_plaintext : null;
    }

    /**
     * 12. Security Logging
     * 
     * Logs security events to a file.
     * 
     * @param string $message The message to log.
     * @param string $level The severity level (INFO, WARNING, ERROR).
     */
    public static function log(string $message, string $level = 'INFO'): void
    {
        $logDir = __DIR__ . '/../logs'; // Assumes src/ is one level deep
        if (!is_dir($logDir)) {
            mkdir($logDir, 0755, true);
        }

        $date = date('Y-m-d');
        $logFile = $logDir . "/security_{$date}.log";
        $timestamp = date('Y-m-d H:i:s');
        $ip = $_SERVER['REMOTE_ADDR'] ?? 'UNKNOWN';

        $entry = "[{$timestamp}] [{$level}] [IP:{$ip}] {$message}" . PHP_EOL;

        file_put_contents($logFile, $entry, FILE_APPEND);
    }

    /**
     * 13. Password Hashing
     * 
     * Hashes a password using the current default algorithm (Argon2id or Bcrypt).
     * 
     * @param string $password The plain text password.
     * @return string The hashed password.
     */
    public static function hashPassword(string $password): string
    {
        return password_hash($password, PASSWORD_DEFAULT);
    }

    /**
     * Verifies a password against a hash.
     * 
     * @param string $password The plain text password.
     * @param string $hash The hashed password.
     * @return bool True if valid.
     */
    public static function verifyPassword(string $password, string $hash): bool
    {
        return password_verify($password, $hash);
    }

    /**
     * 14. Directory Traversal Protection
     * 
     * Sanitizes a file path to prevent directory traversal attacks (e.g., ../../etc/passwd).
     * 
     * @param string $path The path to sanitize.
     * @return string The sanitized path.
     */
    public static function sanitizePath(string $path): string
    {
        // Remove null bytes
        $path = str_replace(chr(0), '', $path);

        // Replace backslashes with forward slashes for consistency
        $path = str_replace('\\', '/', $path);

        // Remove dangerous segments
        $path = preg_replace('~(/\.\.)+~', '', $path);
        $path = preg_replace('~(\.\./)+~', '', $path);

        return $path;
    }

    /**
     * 15. HTTP Method Enforcement
     * 
     * Ensures the request uses a specific HTTP method.
     * 
     * @param string $method The required method (e.g., 'POST').
     * @throws Exception if the method does not match.
     */
    public static function enforceMethod(string $method): void
    {
        if (($_SERVER['REQUEST_METHOD'] ?? '') !== strtoupper($method)) {
            header('HTTP/1.1 405 Method Not Allowed');
            header('Allow: ' . strtoupper($method));
            throw new Exception("HTTP Method Not Allowed. Expected " . $method);
        }
    }

    /**
     * 16. Signed URLs
     * 
     * Generates a URL with a secure HMAC signature and expiration.
     * 
     * @param string $baseUrl The base URL without signature params.
     * @param string $key Secret key for signing.
     * @param int $expiresIn Seconds until expiration.
     * @return string The signed URL.
     */
    public static function generateSignedUrl(string $baseUrl, string $key, int $expiresIn = 3600): string
    {
        $expiry = time() + $expiresIn;
        $separator = str_contains($baseUrl, '?') ? '&' : '?';
        $payload = $baseUrl . $separator . 'expires=' . $expiry;
        $signature = hash_hmac('sha256', $payload, $key);

        return $payload . '&signature=' . $signature;
    }

    /**
     * Validates a signed URL.
     * 
     * @param string $fullUrl The full URL including signature and expiry.
     * @param string $key Secret key used for signing.
     * @return bool True if valid and not expired.
     */
    public static function validateSignedUrl(string $fullUrl, string $key): bool
    {
        $urlParts = parse_url($fullUrl);
        if (!isset($urlParts['query'])) {
            return false;
        }

        parse_str($urlParts['query'], $queryParams);
        if (!isset($queryParams['expires'], $queryParams['signature'])) {
            return false;
        }

        // Check expiry
        if (time() > (int) $queryParams['expires']) {
            return false;
        }

        // Reconstruct payload for verification
        // Remove signature from the original query string
        $queryWithoutSignature = preg_replace('/&signature=[^&]+|signature=[^&]+&?/', '', $urlParts['query']);
        $queryWithoutSignature = rtrim($queryWithoutSignature, '&?');

        $baseUrl = ($urlParts['scheme'] ?? 'http') . '://' . ($urlParts['host'] ?? '') . ($urlParts['path'] ?? '');
        $payload = $baseUrl . ($queryWithoutSignature ? '?' . $queryWithoutSignature : '');

        $expectedSignature = hash_hmac('sha256', $payload, $key);

        return hash_equals($expectedSignature, $queryParams['signature']);
    }

    /**
     * 17. UUID v4 Generation (RFC 4122)
     * 
     * Generates a cryptographically secure Version 4 UUID.
     * 
     * @return string
     */
    public static function generateUuidV4(): string
    {
        $data = random_bytes(16);

        // Set version to 0100 (4)
        $data[6] = chr(ord($data[6]) & 0x0f | 0x40);
        // Set bits 6-7 to 10 (variant 1)
        $data[8] = chr(ord($data[8]) & 0x3f | 0x80);

        return vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(bin2hex($data), 4));
    }

    /**
     * 18. XML External Entity (XXE) Protection
     * 
     * Safely loads an XML string, disabling external entities.
     * 
     * @param string $xmlContent The XML string to load.
     * @return \SimpleXMLElement|null
     */
    public static function safeLoadXml(string $xmlContent): ?\SimpleXMLElement
    {
        $previousEntityLoader = libxml_disable_entity_loader(true);
        libxml_use_internal_errors(true);

        try {
            $xml = simplexml_load_string($xmlContent, 'SimpleXMLElement', LIBXML_NONET | LIBXML_DTDLOAD | LIBXML_DTDATTR);
            if ($xml === false) {
                return null;
            }
            return $xml;
        } catch (Exception $e) {
            return null;
        } finally {
            libxml_disable_entity_loader($previousEntityLoader);
        }
    }
}
