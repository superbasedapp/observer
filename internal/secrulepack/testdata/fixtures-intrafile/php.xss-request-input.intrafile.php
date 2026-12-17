<?php

// Cross-function taint in one file (--taint-intrafile): the request value is
// handed to a helper that holds the sink, or a helper returns it.
function use_value($value)
{
    // ruleid: php.xss-request-input
    echo '<p>' . $value . '</p>';
}

function wanted()
{
    return $_GET['title'];
}

// The sanitizer sits in the helper.
function cleaned($value)
{
    return htmlspecialchars($value);
}

// The helper turns the value into a number.
function page_number($value)
{
    return absint($value);
}

function handler()
{
    use_value($_GET['title']);
    // ruleid: php.xss-request-input
    echo '<p>' . wanted() . '</p>';
    // ok: php.xss-request-input
    echo '<p>' . cleaned($_GET['title']) . '</p>';
    // ok: php.xss-request-input
    echo '<p>Page ' . page_number($_GET['page']) . '</p>';
}
