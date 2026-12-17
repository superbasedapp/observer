<?php

// Cross-function taint in one file (--taint-intrafile): the request value is
// handed to a helper that holds the sink, or a helper returns it.
function use_value($value)
{
    // ruleid: php.path-traversal-request
    readfile('/srv/files/' . $value);
}

function wanted()
{
    return $_GET['name'];
}

// The sanitizer sits in the helper.
function cleaned($value)
{
    return basename($value);
}

// The helper keeps letters and digits only.
function only_word($value)
{
    return preg_replace('/[^A-Za-z0-9]/', '', $value);
}

function handler()
{
    use_value($_GET['name']);
    // ruleid: php.path-traversal-request
    readfile('/srv/files/' . wanted());
    // ok: php.path-traversal-request
    readfile('/srv/files/' . cleaned($_GET['name']));
    // ok: php.path-traversal-request
    readfile('/srv/files/' . only_word($_GET['name']));
}
