<?php

// Autoloader (Manual require for this standalone example)
require_once __DIR__ . '/../src/Security.php';

use SecurityCore\Security;

// --- 4. Secure Session Start & 5. Secure Headers ---
// Instead of standard session_start(), we use our hardened method.
Security::secureSessionStart();

// --- 10. Check Session Hijacking ---
// Protect against session theft
try {
    Security::checkSessionHijacking();
} catch (Exception $e) {
    die($e->getMessage());
}

// Send security headers (X-Frame-Options, X-Content-Type-Options, etc.)
Security::secureHeaders();

// Example Encryption Key (Should be stored securely in .env)
$encryptionKey = '12345678901234567890123456789012'; // 32 bytes

// --- Mock Database Connection ---
try {
    // For demonstration, using an in-memory SQLite database
    $pdo = new PDO('sqlite::memory:');
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);

    // Create a dummy table with an 'secret_data' column for encrypted info
    $pdo->exec("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, email TEXT, secret_data TEXT)");
    $pdo->exec("INSERT INTO users (username, email, secret_data) VALUES ('admin', 'admin@example.com', '')");

} catch (PDOException $e) {
    die("Database connection failed: " . $e->getMessage());
}

// --- 1. CSRF Protection Example ---

// Generate CSRF Token
if ($_SERVER['REQUEST_METHOD'] === 'GET') {
    $csrfToken = Security::generateCsrfToken();
}

// Handle Form Submission
$message = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    try {
        // --- 8. Check Honeypot ---
        if (Security::checkHoneypot(name: 'hp_check')) {
            Security::log("Bot detected via Honeypot.", "WARNING");
            throw new Exception("Bot detected! Honeypot filled.");
        }

        // --- 6. Rate Limiting Example ---
        if (!Security::rateLimit('form_submission', 3, 60)) {
            Security::log("Rate limit exceeded for user.", "WARNING");
            throw new Exception("Rate limit exceeded! Please try again later.");
        }

        // Validate CSRF Token
        $token = $_POST['csrf_token'] ?? null;
        if (!Security::validateCsrfToken($token)) {
            Security::log("Invalid CSRF token attempt.", "ERROR");
            throw new Exception("CSRF Token Invalid!");
        }

        $message = "<div style='color:green'>Checks Passed! Processing...</div>";
        
        // --- 9. Input Validation ---
        $emailInput = $_POST['email'] ?? '';
        if (!Security::validate($emailInput, 'email')) {
             throw new Exception("Invalid Email Address!");
        }

        // --- 7. Secure File Upload ---
        if (isset($_FILES['userfile']) && $_FILES['userfile']['error'] === UPLOAD_ERR_OK) {
            $uploadDir = __DIR__ . '/uploads';
            if (!is_dir($uploadDir)) mkdir($uploadDir);
            
            try {
                $newFilename = Security::secureUpload($_FILES['userfile'], ['jpg', 'png'], $uploadDir);
                $message .= "<br>File uploaded safely as: " . $newFilename;
                Security::log("File uploaded: $newFilename", "INFO");
            } catch (Exception $e) {
                Security::log("File upload failed: " . $e->getMessage(), "ERROR");
                throw $e;
            }
        }

        // --- 2. XSS Protection & 3. SQL Injection ---
        $username = Security::clean($_POST['username'] ?? ''); 
        $email = Security::clean($emailInput, true); 
        
        // --- 11. Encryption Example ---
        // Let's encrypt the email before storing it as 'secret_data' just for demo
        $encryptedEmail = Security::encrypt($email, $encryptionKey);

        $message .= "<br><strong>Cleaned Input:</strong>";
        $message .= "<br>Username: " . $username;
        $message .= "<br>Email: " . $email;
        $message .= "<br>Encrypted Email (stored): " . substr($encryptedEmail, 0, 20) . "...";

        // DB Insert with Encryption
        $sql = "INSERT INTO users (username, email, secret_data) VALUES (:username, :email, :secret)";
        Security::dbQuery($pdo, $sql, ['username' => 'newuser', 'email' => $email, 'secret' => $encryptedEmail]);

        // Decrypt verification
        $decrypted = Security::decrypt($encryptedEmail, $encryptionKey);
        $message .= "<br>Decrypted Verification: " . $decrypted;

        Security::log("User form processed successfully.", "INFO");

    } catch (Exception $e) {
        $message = "<div style='color:red'>Error: " . $e->getMessage() . "</div>";
    }
} else {
    $csrfToken = Security::generateCsrfToken();
}
?>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Security Class Universal Demo</title>
    <style>
        body { font-family: sans-serif; max-width: 600px; margin: 2rem auto; padding: 1rem; border: 1px solid #ccc; border-radius: 8px; }
        label { display: block; margin-top: 1rem; }
        input[type="text"], input[type="email"] { width: 100%; padding: 0.5rem; margin-top: 0.5rem; }
        button { margin-top: 1rem; padding: 0.5rem 1rem; background: #007bff; color: white; border: none; cursor: pointer; }
        button:hover { background: #0056b3; }
        .code-block { background: #f4f4f4; padding: 1rem; border-left: 4px solid #007bff; margin-top: 1rem; font-family: monospace; }
    </style>
</head>
<body>

    <h2>PHP Security Class - Full Demo</h2>
    
    <?= $message ?>

    <form method="POST" action="" enctype="multipart/form-data">
        <!-- Include CSRF Token -->
        <input type="hidden" name="csrf_token" value="<?= $csrfToken ?>">

        <!-- Honeypot Field -->
        <?= Security::honeypot('hp_check') ?>

        <label for="username">Username:</label>
        <input type="text" id="username" name="username" placeholder="admin" required>

        <label for="email">Email (Will be validated & encrypted):</label>
        <input type="email" id="email" name="email" placeholder="user@example.com" required>

        <label for="userfile">Upload Avatar (JPG/PNG only):</label>
        <input type="file" id="userfile" name="userfile" accept=".jpg,.png">

        <button type="submit">Submit Securely</button>
    </form>

    <div class="code-block">
        <strong>Active Protections:</strong>
        <ul>
            <li><strong>SQLi & XSS:</strong> PDO & Escaping.</li>
            <li><strong>CSRF:</strong> Token validation.</li>
            <li><strong>Session:</strong> Anti-hijacking & Secure cookies.</li>
            <li><strong>Spam:</strong> Honeypot & Rate Limiting.</li>
            <li><strong>Files:</strong> Secure Upload (MIME/Name rand).</li>
            <li><strong>Encryption:</strong> AES-256-GCM.</li>
            <li><strong>Logging:</strong> Events logged to <code>logs/</code> file.</li>
            <li><strong>Passwords:</strong> Secure Hashing (Argon2/Bcrypt).</li>
            <li><strong>Signed URLs:</strong> HMAC protected temporary links.</li>
            <li><strong>Paths:</strong> Directory Traversal protection.</li>
            <li><strong>UUIDs:</strong> Secure v4 identifiers.</li>
        </ul>
        <hr>
        <strong>New Features Snippet:</strong>
        <pre>
<?php
// UUID
echo "Generated UUID: " . Security::generateUuidV4() . "\n";

// Path Sanitization
$unsafe = "../../configs/database.php";
echo "Sanitized Path: " . Security::sanitizePath($unsafe) . "\n";

// Signed URL
$key = "secret_signing_key";
$signed = Security::generateSignedUrl("download.php?file=report.pdf", $key, 300);
echo "Signed URL: " . $signed . "\n";
echo "Is Valid: " . (Security::validateSignedUrl($signed, $key) ? 'Yes' : 'No') . "\n";

// Password Hashing
$pass = "user_password_123";
$hash = Security::hashPassword($pass);
echo "Password Hash: " . substr($hash, 0, 30) . "...\n";
echo "Verify: " . (Security::verifyPassword($pass, $hash) ? 'Success' : 'Fail') . "\n";
?>
        </pre>
    </div>

</body>
</html>