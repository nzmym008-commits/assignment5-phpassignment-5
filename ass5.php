<?php
declare(strict_types=1);
session_start();

/**
 * Encode output safely for HTML context (prevents XSS)
 */
function e(string $value): string {
    return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

/**
 * Basic input trimming + length guard (not a replacement for output encoding)
 */
function clean_input(string $value, int $maxLen = 500): string {
    $value = trim($value);
    if (mb_strlen($value, 'UTF-8') > $maxLen) {
        $value = mb_substr($value, 0, $maxLen, 'UTF-8');
    }
    return $value;
}

/**
 * Security headers (good practice for XSS hardening)
 * NOTE: CSP below blocks inline scripts by default.
 */
header("X-Content-Type-Options: nosniff");
header("X-Frame-Options: DENY");
header("Referrer-Policy: strict-origin-when-cross-origin");
header("Permissions-Policy: geolocation=(), microphone=(), camera=()");
header("Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'");

/**
 * Simple storage using session for demo (can replace with DB)
 */
if (!isset($_SESSION['comments'])) {
    $_SESSION['comments'] = [];
}

$err = "";
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $name = clean_input($_POST['name'] ?? "", 60);
    $comment = clean_input($_POST['comment'] ?? "", 500);

    if ($name === "" || $comment === "") {
        $err = "الاسم والتعليق مطلوبين.";
    } else {
        // Store raw (or cleaned) text; display will be escaped.
        $_SESSION['comments'][] = [
            'name' => $name,
            'comment' => $comment,
            'time' => date('Y-m-d H:i:s'),
        ];

        // Prevent form re-submission (PRG pattern)
        header("Location: " . $_SERVER['PHP_SELF']);
        exit;
    }
}
?>
<!doctype html>
<html lang="ar" dir="rtl">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>XSS Safe Demo</title>
  <style>
    body{font-family:system-ui,Segoe UI,Tahoma,Arial; margin:24px;}
    input,textarea{width:100%; padding:10px; margin:8px 0;}
    button{padding:10px 16px; cursor:pointer;}
    .card{border:1px solid #ddd; padding:12px; margin:12px 0; border-radius:10px;}
    .meta{color:#666; font-size:12px;}
    .err{color:#b00020;}
  </style>
</head>
<body>

  <h2>نموذج تعليقات (محمي ضد XSS)</h2>

  <?php if ($err !== ""): ?>
    <p class="err"><?php echo e($err); ?></p>
  <?php endif; ?>

  <form method="post" autocomplete="off">
    <label>الاسم</label>
    <input name="name" maxlength="60" required>

    <label>التعليق</label>
    <textarea name="comment" rows="4" maxlength="500" required></textarea>

    <button type="submit">إرسال</button>
  </form>

  <hr>

  <h3>التعليقات</h3>

  <?php if (count($_SESSION['comments']) === 0): ?>
    <p>لا توجد تعليقات بعد.</p>
  <?php else: ?>
    <?php foreach (array_reverse($_SESSION['comments']) as $c): ?>
      <div class="card">
        <div><strong><?php echo e($c['name']); ?></strong></div>
        <div class="meta"><?php echo e($c['time']); ?></div>
        <p><?php echo nl2br(e($c['comment'])); ?></p>
      </div>
    <?php endforeach; ?>
  <?php endif; ?>

</body>
</html>
