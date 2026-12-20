<?php
$db = new PDO('sqlite::memory:');
$db->exec("CREATE TABLE users (id INTEGER, name TEXT)");

$id = (int) ($_GET['id'] ?? 0);
$stmt = $db->prepare('SELECT name FROM users WHERE id = ?');
$stmt->execute([$id]);
$name = $stmt->fetchColumn() ?: 'guest';

$base = realpath(__DIR__ . '/avatars');
$avatar = realpath($base . '/' . basename($_GET['avatar'] ?? 'default.png'));
if ($avatar === false || strpos($avatar, $base . DIRECTORY_SEPARATOR) !== 0) {
    $avatar = $base . '/default.png';
}

$host = $_GET['host'] ?? 'localhost';
$ping = shell_exec('ping -c 1 ' . escapeshellarg($host));

echo '<p>Hello, ' . htmlspecialchars($name, ENT_QUOTES, 'UTF-8') . '</p>';
echo '<img src="/avatars/' . htmlspecialchars(basename($avatar), ENT_QUOTES, 'UTF-8') . '">';
echo '<pre>' . htmlspecialchars((string) $ping, ENT_QUOTES, 'UTF-8') . '</pre>';
