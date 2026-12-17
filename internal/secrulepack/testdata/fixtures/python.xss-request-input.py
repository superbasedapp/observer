import html
from urllib.parse import quote

import jinja2
from django.http import HttpResponse
from django.template import Context, Template
from django.template.loader import get_template
from django.utils.html import format_html
from django.utils.safestring import mark_safe
from flask import Flask, jsonify, make_response, redirect, render_template, request, url_for
from markupsafe import Markup, escape

app = Flask(__name__)


@app.route("/hello")
def hello():
    name = request.args.get("name", "")
    # ruleid: python.xss-request-input
    banner = Markup("<b>Hello " + name + "</b>")
    # ok: python.xss-request-input
    safe_banner = Markup("<b>Hello %s</b>") % name
    # ok: python.xss-request-input
    escaped = Markup("<b>Hello " + str(escape(name)) + "</b>")
    # ok: python.xss-request-input
    page = Markup(render_template("hello.html", name=name))
    # ruleid: python.xss-request-input
    return banner + safe_banner + escaped + page


def profile(request):
    bio = request.POST["bio"]
    # ruleid: python.xss-request-input
    note = mark_safe("<p>" + bio + "</p>")
    # ruleid: python.xss-request-input
    return HttpResponse("<h1>" + request.GET.get("title", "") + "</h1>")


def profile_text(request):
    bio = request.POST["bio"]
    # ok: python.xss-request-input
    a = HttpResponse(bio, content_type="text/plain")
    # ok: python.xss-request-input
    b = HttpResponse("<p>" + html.escape(bio) + "</p>")
    return a or b


# The program's own values, not request input.
def badge(label):
    # ok: python.xss-request-input
    return mark_safe("<span class=badge>" + label + "</span>")


# Django's escaping helpers: format_html escapes its arguments, a
# percent-encoded value carries no quote or bracket, and an object's own
# address comes from reverse().
def item_links(request):
    item_id = request.GET["id"]
    # ok: python.xss-request-input
    a = HttpResponse(format_html('<a href="/items/{}">{}</a>', item_id, item_id))
    # ok: python.xss-request-input
    b = mark_safe(f'<a href="/items/?back={quote(request.GET["back"])}">back</a>')
    item = Item.objects.get(pk=item_id)
    # ok: python.xss-request-input
    c = mark_safe(f'<a href="{item.get_absolute_url()}">{escape(item)}</a>')
    return a, b, c


# A Django template renders the value with autoescaping.
def greeting(request):
    page = Template("Hello {{ name }}")
    # ok: python.xss-request-input
    a = HttpResponse(page.render(Context({"name": request.GET.get("name")})))
    # ok: python.xss-request-input
    b = HttpResponse(get_template("hello.html").render({"name": request.GET["name"]}, request))
    return a or b


# A literal content type a browser does not run as a page.
def raw_body(request, charset):
    # ok: python.xss-request-input
    a = HttpResponse(request.body, content_type="text/plain; charset=%s" % charset)
    # ok: python.xss-request-input
    b = HttpResponse(request.body, "application/octet-stream")
    return a or b


# A page content type named explicitly, and a Jinja2 template, which does
# not escape by default.
def raw_page(request):
    # ruleid: python.xss-request-input
    a = HttpResponse(request.body, content_type="text/html; charset=utf-8")
    # ruleid: python.xss-request-input
    b = HttpResponse(request.GET["svg"], content_type="image/svg+xml")
    # ruleid: python.xss-request-input
    c = HttpResponse(jinja2.Template("Hi {{ n }}").render(n=request.GET["n"]))
    return a or b or c


# Flask sends a view's string return value as text/html.

@app.route("/search")
def search():
    q = request.args.get("q", "")
    # ruleid: python.xss-request-input
    return "<h1>Results for " + q + "</h1>"


@app.get("/hello/<name>")
def hello_name(name):
    # ruleid: python.xss-request-input
    return f"<p>Hello {request.args['who']}</p>", 200


@app.route("/echo", methods=["POST"])
def echo():
    msg = request.form["msg"]
    # ruleid: python.xss-request-input
    return make_response("<div>%s</div>" % msg)


@app.route("/raw")
def raw():
    body = request.args.get("body")
    # ruleid: python.xss-request-input
    return body


@app.route("/safe")
def safe():
    q = request.args.get("q", "")
    if not q:
        # ok: python.xss-request-input
        return redirect(url_for("search", q=q))
    # ok: python.xss-request-input
    return jsonify(q=q)


@app.route("/safe2")
def safe2():
    q = request.args.get("q", "")
    # ok: python.xss-request-input
    return {"q": q}


@app.route("/safe3")
def safe3():
    q = request.args.get("q", "")
    # ok: python.xss-request-input
    return "<h1>Results for " + str(escape(q)) + "</h1>"


@app.route("/safe4")
def safe4():
    # ok: python.xss-request-input
    return render_template("search.html", q=request.args.get("q"))


@app.route("/count")
def count():
    n = int(request.args.get("n", "0"))
    # ok: python.xss-request-input
    return "<p>" + str(n) + "</p>"


def flask_helper(q):
    # ok: python.xss-request-input
    return "<p>" + q + "</p>"
