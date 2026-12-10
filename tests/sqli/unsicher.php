<?php
// Jede mit „// ERWARTET: STUFE“ markierte Zeile muss ubusec melden – und nur diese.

$pdo->query("SELECT * FROM t WHERE id=" . $_GET['id']);                       // ERWARTET: HOCH
$pdo->query("SELECT * FROM t WHERE name='{$_POST['name']}'");                  // ERWARTET: HOCH
mysqli_query($conn, "DELETE FROM t WHERE id=$_GET[id]");                       // ERWARTET: HOCH
mysql_query("SELECT * FROM t WHERE a='" . $_REQUEST['a'] . "'");               // ERWARTET: HOCH

// abgeleitete Variable, Interpolation
$name = trim($_POST['name']);
$res = $db->query("SELECT * FROM users WHERE name='$name'");                    // ERWARTET: HOCH

// prepare mit verkettetem String ist NICHT sicher
$st = $pdo->prepare("SELECT * FROM t WHERE c = '" . $_COOKIE['c'] . "' AND x = ?");  // ERWARTET: HOCH
$st->execute([1]);

// SQL-Text in einer Variablen zusammengebaut, über mehrere Zeilen
$where = $_GET['filter'];
$sql = "SELECT * FROM lessons
        WHERE " . $where;
$pdo->query($sql);                                                              // ERWARTET: HOCH

// .= hängt Benutzereingaben an
$q = "SELECT * FROM t WHERE 1=1";
$q .= " AND owner = '" . $_POST['owner'] . "'";
$pdo->exec($q);                                                                 // ERWARTET: HOCH

// WordPress ohne $wpdb->prepare
$wpdb->query("DELETE FROM {$wpdb->prefix}x WHERE id = " . $_POST['id']);      // ERWARTET: HOCH
$wpdb->get_results("SELECT * FROM t WHERE s = '$_GET[s]'");                    // ERWARTET: HOCH

// foreach über Eingaben
foreach ($_POST['ids'] as $id) {
    $pdo->exec("DELETE FROM t WHERE id = $id");                                 // ERWARTET: HOCH
}

// maskiert, aber ohne Anführungszeichen (Zahl) – Maskieren schützt hier nicht
$uid = mysqli_real_escape_string($conn, $_POST['id']);
mysqli_query($conn, "SELECT * FROM users WHERE user_id = $uid");                // ERWARTET: HOCH

// Bedingung ? A : B – die Eingabe steckt in einem Zweig
$filter = isset($_GET['f']) ? $_GET['f'] : '1=1';
$pdo->query("SELECT * FROM t WHERE $filter");                                   // ERWARTET: HOCH
$q2 = $_POST['q'] ?: 'x';
$pdo->query("SELECT * FROM t WHERE name = '$q2'");                              // ERWARTET: HOCH

// Grenzfälle: Spalten- und Tabellennamen – Platzhalter greifen hier nicht
$sort = $_GET['sort'];
$pdo->query("SELECT * FROM t ORDER BY $sort");                                  // ERWARTET: MITTEL
$dir = $_GET['dir'] ?? 'ASC';
$pdo->query("SELECT * FROM t ORDER BY name " . $dir);                          // ERWARTET: MITTEL
$tbl = $_POST['table'];
$st = $pdo->prepare("SELECT * FROM `$tbl` WHERE id = ?");                       // ERWARTET: MITTEL
