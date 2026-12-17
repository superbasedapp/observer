<?php

function login_done($request)
{
    $target = $_GET['next'];
    // ruleid: php.open-redirect
    header('Location: ' . $target);
    // ruleid: php.open-redirect
    header("Location: {$_POST['return_to']}");
    // ruleid: php.open-redirect
    header('Location: //' . $_GET['host'] . '/welcome');
    // ruleid: php.open-redirect
    return redirect($request->input('return_to'));
}

function back($request)
{
    // ruleid: php.open-redirect
    return redirect()->away($request->query('url'));
}

function wp($request)
{
    // ruleid: php.open-redirect
    wp_redirect($_REQUEST['redirect_to']);
    exit;
}

function safe($request)
{
    // ok: php.open-redirect
    header('Location: /items/' . $_GET['id']);
    // ok: php.open-redirect
    header('Location: https://shop.example.com/cart?item=' . $_GET['item']);
    // ok: php.open-redirect
    header('X-Request-Id: ' . $_GET['rid']);
    $page = Page::findOrFail($request->input('id'));
    // ok: php.open-redirect
    redirect($page->getUrl());
    // ok: php.open-redirect
    redirect(route('pages.show', ['id' => $request->input('id')]));
    // ok: php.open-redirect
    return redirect('/dashboard?tab=' . $request->query('tab'));
}

// The program's own values, not request input.
function home(string $path)
{
    // ok: php.open-redirect
    header('Location: ' . $path);
}

function query_string_hop()
{
    // ruleid: php.open-redirect
    header('Location: ' . $_SERVER['QUERY_STRING']);
}

function wp_url_argument()
{
    // ruleid: php.open-redirect
    wp_redirect(add_query_arg('saved', '1', $_GET['return_to']));
    exit;
}

// The request's own URL and headers: a link cannot point them elsewhere.
function to_https()
{
    // ok: php.open-redirect
    header('Location: https://' . $_SERVER['HTTP_HOST'] . $_SERVER['REQUEST_URI']);
    // ok: php.open-redirect
    wp_redirect($_SERVER['HTTP_REFERER']);
}

// A number, a site URL builder, or a fixed page or query part before the input.
function wp_safe_targets()
{
    // ok: php.open-redirect
    header('Location: ' . absint($_GET['n']));
    $prev = $_GET['step'] - 1;
    // ok: php.open-redirect
    header('Location: ' . $prev);
    // ok: php.open-redirect
    wp_redirect(admin_url('options.php?tab=' . $_GET['tab']));
    $back = self_admin_url('themes.php?theme=' . $_REQUEST['theme']);
    // ok: php.open-redirect
    wp_redirect($back);
    $to = 'settings.php?saved=' . $_POST['section'];
    // ok: php.open-redirect
    wp_redirect($to);
    // ok: php.open-redirect
    wp_redirect('profile.php?updated=' . $_GET['u']);
    $anchor = '#row-' . $_GET['row'];
    // ok: php.open-redirect
    wp_redirect($anchor);
}

// add_query_arg() puts its values in the query string; only its URL argument
// sets the host. A filter returns the value it filters.
function wp_query_args()
{
    // ok: php.open-redirect
    wp_redirect(add_query_arg(array('s' => $_GET['s']), 'search.php'));
    // ok: php.open-redirect
    wp_redirect(add_query_arg('paged', $_GET['paged']));
    // ok: php.open-redirect
    wp_redirect(remove_query_arg($_GET['drop'], 'list.php'));
    $dest = apply_filters('after_save_redirect', 'admin.php', $_POST['ids']);
    // ok: php.open-redirect
    wp_redirect($dest);
}

// A nonce check dies on a forged request before the redirect.
function bulk_done()
{
    check_admin_referer('bulk-items');
    // ok: php.open-redirect
    wp_redirect($_REQUEST['_return']);
    exit;
}

// route() with no argument is the matched route, not request input.
function route_home($request)
{
    // ok: php.open-redirect
    return redirect($request->route()->getPrefix());
}
