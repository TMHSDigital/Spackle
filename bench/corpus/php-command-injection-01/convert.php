<?php
require __DIR__ . '/lib/Thumbnail.php';

$name = basename($_POST['image'] ?? '');
$size = $_POST['size'] ?? '128x128';
echo Thumbnail::make(__DIR__ . '/uploads/' . $name, $size);
