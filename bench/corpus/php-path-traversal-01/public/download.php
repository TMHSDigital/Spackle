<?php
$base = __DIR__ . '/../reports/';
$file = $_GET['file'] ?? '';
if ($file === '') {
    http_response_code(400);
    exit('missing file');
}
$path = $base . $file;
if (!is_file($path)) {
    http_response_code(404);
    exit('not found');
}
header('Content-Type: text/plain');
readfile($path);
