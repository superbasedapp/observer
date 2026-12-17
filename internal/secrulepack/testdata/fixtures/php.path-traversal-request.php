<?php

const BASE = '/srv/uploads/';

function download($request)
{
    $name = $_GET['name'];
    // ruleid: php.path-traversal-request
    readfile(BASE . $name);
    // ruleid: php.path-traversal-request
    $data = file_get_contents("/srv/reports/{$_POST['report']}.csv");
    // ruleid: php.path-traversal-request
    include $_GET['page'] . '.php';
    // ruleid: php.path-traversal-request
    unlink(BASE . $request->input('file'));
    // ruleid: php.path-traversal-request
    return response()->download(storage_path('exports/' . $request->query('export')));
}

function upload()
{
    // ruleid: php.path-traversal-request
    move_uploaded_file($_FILES['doc']['tmp_name'], BASE . $_FILES['doc']['name']);
}

function safe($request)
{
    // ok: php.path-traversal-request
    readfile(BASE . basename($_GET['name']));
    // ok: php.path-traversal-request
    $data = file_get_contents('/srv/reports/report-' . (int) $_GET['id'] . '.csv');
    // ok: php.path-traversal-request
    file_put_contents(BASE . 'upload.bin', $_POST['body']);
    // ok: php.path-traversal-request
    include __DIR__ . '/views/header.php';
    // ok: php.path-traversal-request
    $cached = file_get_contents('/srv/cache/' . sha1($_GET['url']) . '.json');
    // ok: php.path-traversal-request
    require_once $_SERVER['DOCUMENT_ROOT'] . '/config.php';
    return $data;
}

// The program's own values, not request input.
function cleanup(string $dir)
{
    // ok: php.path-traversal-request
    rmdir(BASE . $dir);
}

// Checks that do not hold the value to a safe set.
function weak_checks()
{
    $theme = $_GET['theme'];
    if (!ctype_alnum($theme)) {
        // ruleid: php.path-traversal-request
        include BASE . $theme . '.php';
    }
    $part = $_GET['part'];
    if (preg_match('/[a-z]+/', $part)) {
        // ruleid: php.path-traversal-request
        readfile(BASE . $part);
    }
}

// Checks that leave only letters, digits, "_", "-" and ".", or no "..".
function checked_names()
{
    $lang = $_GET['lang'];
    if (ctype_alpha($lang)) {
        // ok: php.path-traversal-request
        include BASE . 'lang/' . $lang . '.php';
    }
    $tpl = $_GET['tpl'];
    if (!ctype_alnum($tpl)) {
        exit('bad template');
    }
    // ok: php.path-traversal-request
    include BASE . 'tpl/' . $tpl . '.php';
    $slug = $_POST['slug'];
    if (!preg_match('/^[a-z0-9_-]+$/', $slug)) {
        exit;
    }
    // ok: php.path-traversal-request
    unlink(BASE . $slug);
    $key = $_GET['key'];
    if (preg_match('/[^a-zA-Z0-9]/', $key)) {
        exit;
    }
    // ok: php.path-traversal-request
    readfile(BASE . $key);
    $rel = $_GET['rel'];
    if (str_contains($rel, '..')) {
        exit;
    }
    // ok: php.path-traversal-request
    readfile(BASE . $rel);
    // ok: php.path-traversal-request
    readfile(BASE . preg_replace('/[^a-z0-9.]/', '', $_GET['img']));
    // ok: php.path-traversal-request
    readfile(BASE . str_replace('..', '', $_GET['doc']));
}

// WordPress path checks.
function wp_checked_paths()
{
    $plugin = $_REQUEST['plugin'];
    if (validate_file($plugin)) {
        wp_die('invalid path');
    }
    // ok: php.path-traversal-request
    include WP_PLUGIN_DIR . '/' . $plugin;
    $file = $_GET['file'];
    validate_file_to_edit($file, array('style.css', 'functions.php'));
    // ok: php.path-traversal-request
    $text = file_get_contents(get_stylesheet_directory() . '/' . $file);
    // ok: php.path-traversal-request
    readfile(BASE . sanitize_file_name($_GET['attachment']));
    return $text;
}

// The resolved path is kept under the base directory.
function resolved_path()
{
    $full = realpath(BASE . $_GET['path']);
    if ($full === false || !str_starts_with($full, BASE)) {
        exit;
    }
    // ok: php.path-traversal-request
    readfile($full);
}

// An element looked up by the request key is the table's own value.
function from_table()
{
    $pages = array('home' => 'home.php', 'help' => 'help.php');
    // ok: php.path-traversal-request
    include __DIR__ . '/pages/' . $pages[$_GET['p']];
}
