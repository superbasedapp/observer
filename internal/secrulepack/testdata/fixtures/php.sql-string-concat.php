<?php

function search(mysqli $db, PDO $pdo, $request)
{
    $name = $_GET['name'];
    // ruleid: php.sql-string-concat
    $rows = mysqli_query($db, "SELECT * FROM users WHERE name = '$name'");
    // ruleid: php.sql-string-concat
    $stmt = $pdo->query("SELECT * FROM users WHERE id = " . $_POST['id']);
    // ruleid: php.sql-string-concat
    $users = DB::select("SELECT * FROM users WHERE email = '{$request->input('email')}'");
    // ruleid: php.sql-string-concat
    $sorted = User::query()->orderByRaw($request->query('sort') . ' DESC')->get();
    // ruleid: php.sql-string-concat
    $pdo->exec('DELETE FROM sessions WHERE token = "' . $_COOKIE['token'] . '"');
    return [$rows, $stmt, $users, $sorted];
}

function wordpress($wpdb)
{
    // ruleid: php.sql-string-concat
    $wpdb->get_results("SELECT * FROM {$wpdb->posts} WHERE post_title = '" . $_REQUEST['title'] . "'");
    // ok: php.sql-string-concat
    $wpdb->get_results($wpdb->prepare("SELECT * FROM {$wpdb->posts} WHERE post_title = %s", $_REQUEST['title']));
}

function safe(mysqli $db, PDO $pdo, $request)
{
    // ok: php.sql-string-concat
    $stmt = $pdo->prepare('SELECT * FROM users WHERE name = ?');
    $stmt->execute([$_GET['name']]);
    // ok: php.sql-string-concat
    $rows = mysqli_query($db, 'SELECT * FROM users WHERE id = ' . (int) $_GET['id']);
    // ok: php.sql-string-concat
    $users = DB::select('SELECT * FROM users WHERE email = ?', [$request->input('email')]);
    // ok: php.sql-string-concat
    $more = $pdo->query('SELECT * FROM users WHERE name = ' . $pdo->quote($_GET['name']));
    // ok: php.sql-string-concat
    $dbi->query('SELECT * FROM t WHERE c = ' . $dbi->quoteString($_POST['c']));
    // ok: php.sql-string-concat
    $esc = mysqli_query($db, "SELECT * FROM t WHERE c = '" . mysqli_real_escape_string($db, $_GET['c']) . "'");
    return [$rows, $users, $more, $esc];
}

// The program's own values, not request input.
function report(PDO $pdo, string $column)
{
    // ok: php.sql-string-concat
    return $pdo->query("SELECT $column FROM stats");
}

// A loose check does not hold the value to a safe set.
function loose_check(mysqli $db)
{
    $col = $_GET['col'];
    if (preg_match('/^[a-z]/', $col)) {
        // ruleid: php.sql-string-concat
        mysqli_query($db, "SELECT $col FROM items");
    }
}

// Values held to digits or a plain identifier before they reach the query.
function checked_values(mysqli $db, $wpdb)
{
    // ok: php.sql-string-concat
    $wpdb->get_row('SELECT * FROM t WHERE id = ' . absint($_GET['id']));
    $ids = implode(',', array_map('intval', $_POST['ids']));
    // ok: php.sql-string-concat
    $wpdb->query("DELETE FROM t WHERE id IN ($ids)");
    $order = $_GET['order'];
    if (!preg_match('/^\w+$/', $order)) {
        exit;
    }
    // ok: php.sql-string-concat
    mysqli_query($db, "SELECT * FROM t ORDER BY $order");
    $table = $_GET['table'];
    if (preg_match('/[^a-z_]/', $table)) {
        exit;
    }
    // ok: php.sql-string-concat
    mysqli_query($db, "SELECT COUNT(*) FROM $table");
    $num = $_GET['num'];
    if (ctype_digit($num)) {
        // ok: php.sql-string-concat
        mysqli_query($db, "SELECT * FROM t LIMIT $num");
    }
    $field = preg_replace('/[^a-z0-9_]/', '', $_GET['field']);
    // ok: php.sql-string-concat
    mysqli_query($db, "SELECT $field FROM t");
    // ok: php.sql-string-concat
    $wpdb->get_col("SELECT meta_value FROM t WHERE meta_key = '" . sanitize_key($_GET['k']) . "'");
    $columns = array('name' => 'name', 'date' => 'created_at');
    // ok: php.sql-string-concat
    mysqli_query($db, 'SELECT * FROM t ORDER BY ' . $columns[$_GET['sort']]);
}
