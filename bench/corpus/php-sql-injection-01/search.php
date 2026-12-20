<?php
$db = new PDO('sqlite::memory:');
$db->exec("CREATE TABLE products (name TEXT, price INTEGER, hidden INTEGER)");
$db->exec("INSERT INTO products VALUES ('lamp', 30, 0), ('prototype', 999, 1)");

$q = $_GET['q'] ?? '';
$rows = $db->query("SELECT name, price FROM products WHERE hidden = 0 AND name = '" . $q . "'")->fetchAll(PDO::FETCH_ASSOC);

header('Content-Type: application/json');
echo json_encode($rows);
