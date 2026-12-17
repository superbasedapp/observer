<?php

// Cross-function taint in one file (--taint-intrafile): the request value is
// handed to a helper that holds the sink, or a helper returns it.
function use_value($value)
{
    // ruleid: php.open-redirect
    header('Location: ' . $value);
}

function wanted()
{
    return $_GET['next'];
}

// The sanitizer sits in the helper.
function cleaned($value)
{
    return urlencode($value);
}

// A site URL builder in the helper fixes the host.
function settings_url($tab)
{
    return admin_url('options.php?tab=' . $tab);
}

function handler()
{
    use_value($_GET['next']);
    // ruleid: php.open-redirect
    header('Location: ' . wanted());
    // ok: php.open-redirect
    header('Location: ' . cleaned($_GET['next']));
    // ok: php.open-redirect
    wp_redirect(settings_url($_GET['tab']));
}
