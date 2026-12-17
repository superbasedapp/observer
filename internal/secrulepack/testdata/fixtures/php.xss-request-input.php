<?php

function results($request)
{
    $q = $_GET['q'];
    // ruleid: php.xss-request-input
    echo "<p>Results for $q</p>";
    // ruleid: php.xss-request-input
    print '<h1>' . $_POST['title'] . '</h1>';
    // ruleid: php.xss-request-input
    printf('<a href="%s">back</a>', $_SERVER['HTTP_REFERER']);
    // ruleid: php.xss-request-input
    echo $_SERVER['PHP_SELF'];
    // ruleid: php.xss-request-input
    return response('<div>' . $request->input('note') . '</div>');
}

function fail()
{
    // ruleid: php.xss-request-input
    die('Unknown item: ' . $_GET['item']);
}

function safe($request)
{
    // ok: php.xss-request-input
    echo '<p>Results for ' . htmlspecialchars($_GET['q'], ENT_QUOTES, 'UTF-8') . '</p>';
    // ok: php.xss-request-input
    echo 'Page ' . (int) $_GET['page'];
    // ok: php.xss-request-input
    echo e($request->input('name'));
    // ok: php.xss-request-input
    echo esc_html($_POST['comment']);
    // ok: php.xss-request-input
    echo $_SERVER['SERVER_NAME'];
}

// The Referer header read through a request object.
function came_from($request)
{
    // ruleid: php.xss-request-input
    echo '<a href="' . $request->header('referer') . '">back</a>';
}

// Headers a link cannot set in a victim's request.
function agent($request)
{
    // ok: php.xss-request-input
    echo 'Browser: ' . $request->header('user-agent');
    // ok: php.xss-request-input
    echo '<p>' . $_SERVER['HTTP_ACCEPT_LANGUAGE'] . '</p>';
}

// Numbers, counts and checks print no markup.
function counts()
{
    // ok: php.xss-request-input
    echo '<td>' . absint($_GET['n']) . '</td>';
    // ok: php.xss-request-input
    echo number_format($_POST['amount'], 2);
    // ok: php.xss-request-input
    printf('%d items', count($_POST['items']));
    // ok: php.xss-request-input
    echo isset($_GET['debug']) ? 'on' : 'off';
    // ok: php.xss-request-input
    echo 'Previous: ' . ($_GET['page'] - 1);
    // ok: php.xss-request-input
    printf(_n('%s file', '%s files', $_GET['total']), 'many');
}

// WordPress helpers that return escaped or reduced text.
function wp_printed()
{
    // ok: php.xss-request-input
    echo '<input name="tab" value="' . sanitize_key($_GET['tab']) . '">';
    // ok: php.xss-request-input
    echo '<option value="a"' . selected($_GET['mode'], 'a', false) . '>A</option>';
    // ok: php.xss-request-input
    echo '<script>var opts = ' . wp_json_encode($_POST['opts']) . ';</script>';
    // ok: php.xss-request-input
    echo '<a href="?' . http_build_query(array('q' => $_GET['q'])) . '">again</a>';
    $labels = array('new' => 'New', 'old' => 'Old');
    // ok: php.xss-request-input
    echo '<h2>' . $labels[$_GET['kind']] . '</h2>';
    // ok: php.xss-request-input
    echo '<p>' . preg_replace('/[^a-z0-9-]/', '', $_GET['color']) . '</p>';
    $view = $_GET['view'];
    if (ctype_alnum($view)) {
        // ok: php.xss-request-input
        echo '<div class="view-' . $view . '"></div>';
    }
}

// A nonce check dies on a forged request.
function wp_saved()
{
    check_admin_referer('save-note');
    // ok: php.xss-request-input
    echo '<p>Saved ' . $_POST['note_title'] . '</p>';
}

// A response declared as plain text is not read as a page.
function export_text()
{
    header('Content-Type: text/plain; charset=utf-8');
    // ok: php.xss-request-input
    echo $_GET['line'];
}

// The program's own values, not request input.
function badge(string $label)
{
    // ok: php.xss-request-input
    echo "<span class=\"badge\">$label</span>";
}
// A short echo tag in a template.
// ruleid: php.xss-request-input
?><p><?= $_GET['message'] ?></p>
<?php
// ok: php.xss-request-input
?><p><?= htmlspecialchars($_GET['message']) ?></p>
