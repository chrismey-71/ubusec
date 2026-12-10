<?php
// Alle Stellen in dieser Datei sind sicher – ubusec darf hier NICHTS melden.
// Mit „// ok“ markierte Zeilen nennt der Test nur zur Übersicht.

// Beispiel aus dem Bericht (admin.php:55): fester SQL-Text, Wert getrennt über execute()
$pdo->prepare('DELETE FROM scores WHERE id = ?')->execute([(int)$_POST['del']]);

// über mehrere Zeilen verteilt
$st = $pdo->prepare('SELECT * FROM users WHERE name = ? AND class = :class');
$st->execute([$_POST['name']]);
$st->bindValue(':class', $_GET['class']);
$st->bindParam(':class', $_REQUEST['c']);

$name = trim($_POST['name']);
$q = $pdo->prepare("UPDATE users SET name = :n WHERE id = :id");
$q->execute(['n' => $name, 'id' => $_POST['id']]);

// mysqli mit bind_param
$stmt = $db->prepare("INSERT INTO log (msg, ip) VALUES (?, ?)");
$stmt->bind_param('ss', $_POST['msg'], $_COOKIE['ip']);
$stmt = mysqli_prepare($conn, 'SELECT id FROM t WHERE a = ?');
mysqli_stmt_bind_param($stmt, 's', $_GET['a']);

// Heredoc ohne Variablen
$sql = <<<SQL
    SELECT *
    FROM lessons
    WHERE teacher = ?
SQL;
$st = $pdo->prepare($sql);
$st->execute([$_SESSION['uid'] ?? $_GET['t']]);

// Zahl erzwungen oder maskiert
$id = (int)$_GET['id'];
$pdo->query("SELECT * FROM t WHERE id = $id");
$pdo->query("SELECT * FROM t WHERE id = " . intval($_GET['id']));
$pdo->query('SELECT * FROM t WHERE id = ' . (int) $_POST['id']);
$pdo->query("SELECT * FROM t WHERE name = " . $pdo->quote($_GET['name']));
mysqli_query($conn, "SELECT * FROM t WHERE n = '" . mysqli_real_escape_string($conn, $_POST['n']) . "'");

// WordPress: $wpdb->prepare
$wpdb->query($wpdb->prepare("DELETE FROM {$wpdb->prefix}x WHERE id = %d", $_POST['id']));
$rows = $wpdb->get_results($wpdb->prepare("SELECT * FROM t WHERE s = %s", $_GET['s']));

// Spaltenname über feste Auswahl
$sort = match ($_GET['sort'] ?? '') { 'name' => 'name', default => 'id' };
$pdo->query("SELECT * FROM t ORDER BY $sort");
$cols = ['n' => 'name', 'd' => 'created'];
$order = $cols[$_GET['o']] ?? 'id';
$pdo->query("SELECT * FROM t ORDER BY " . $order);

// Variable überschrieben, bevor sie ins SQL geht
$x = $_GET['x'];
$x = 5;
$pdo->query("SELECT * FROM t LIMIT $x");

// Kommentare und HTML zählen nicht
// $pdo->query("SELECT * FROM t WHERE id=" . $_GET['id']);
/* mysqli_query($c, "DELETE FROM t WHERE id=$_GET[id]"); */
?>
<p>mysql_query("SELECT * FROM x WHERE a=" . $_GET['a']);</p>
<?php
$pdo->exec('DELETE FROM sessions WHERE expires < NOW()');

// maskiert und in Anführungszeichen
$n = mysqli_real_escape_string($conn, $_POST['n']);
mysqli_query($conn, "SELECT * FROM t WHERE name = '$n'");
$q2 = "SELECT * FROM t WHERE a = '" . $db->real_escape_string($_GET['a']) . "'";
$db->query($q2);

// Eingabe nur in einer Bedingung – das Ergebnis ist true/false bzw. ein fester Text
$show_archived = isset($_GET['show_archived']) && (string)$_GET['show_archived']==='1';
$where = $show_archived ? '1=1' : 'IFNULL(archived,0)=0';
$st = $pdo->prepare("SELECT * FROM competence_tags WHERE category=? AND $where ORDER BY sort");
$sort = $_GET['sort'] ?? 'last';
$orderBy = ($sort==='first') ? 's.first_name,s.last_name' : 's.last_name,s.first_name';
$pdo->query("SELECT * FROM students s ORDER BY $orderBy");
$dir = strtolower((string)($_GET['dir'] ?? 'asc')) === 'desc' ? 'desc' : 'asc';
$dirSql = $dir === 'desc' ? 'DESC' : 'ASC';
$orderSql = match ($_GET['col'] ?? '') {
  'first_name' => $dirSql === 'DESC'
    ? 'first_name DESC, last_name ASC'
    : 'first_name ASC, last_name ASC',
  default => 'last_name ' . $dirSql,
};
$pdo->query("SELECT * FROM users ORDER BY " . $orderSql);
$pdo->query("SELECT * FROM t ORDER BY name " . (($_GET['d'] ?? '') === 'desc' ? 'DESC' : 'ASC'));
$active = !empty($_POST['only_active']);
$pdo->query("SELECT * FROM t WHERE active = " . ($active ? 1 : 0));
