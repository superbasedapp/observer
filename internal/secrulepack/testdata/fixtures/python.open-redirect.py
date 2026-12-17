from django.http import HttpResponseRedirect
from django.shortcuts import redirect as dj_redirect
from django.utils.http import url_has_allowed_host_and_scheme
from flask import Flask, redirect, request, url_for

app = Flask(__name__)


@app.route("/login/done")
def login_done():
    target = request.args.get("next")
    # ruleid: python.open-redirect
    return redirect(target)


@app.route("/go")
def go():
    # ok: python.open-redirect
    a = redirect(url_for("profile", tab=request.args.get("tab")))
    # ok: python.open-redirect
    b = redirect("/items/" + request.args["id"])
    # ruleid: python.open-redirect
    c = redirect("/" + request.args["path"])
    return a or b or c


def django_done(request):
    target = request.GET.get("next", "/")
    if url_has_allowed_host_and_scheme(target, allowed_hosts={request.get_host()}):
        # ok: python.open-redirect
        return HttpResponseRedirect(target)
    # ruleid: python.open-redirect
    return HttpResponseRedirect(request.POST["return_to"])


# The program's own values, not request input.
def go_home(target):
    # ok: python.open-redirect
    return redirect(target)


# Django's check in a longer condition, with a fallback assigned when it
# fails: the value is checked before the redirect.
def language_done(request):
    target = request.POST.get("next")
    if target and not url_has_allowed_host_and_scheme(url=target, allowed_hosts=None):
        target = "/"
    # ok: python.open-redirect
    return HttpResponseRedirect(target)


# A helper named for the check, called in a nested branch, and a helper that
# returns the checked target.
def after_edit(request):
    target = request.path
    query = request.GET.copy()
    if query:
        target = target + "?" + query.urlencode()
        if not is_safe_redirect(target):
            target = "/"
    # ok: python.open-redirect
    a = dj_redirect(target)
    # ok: python.open-redirect
    b = redirect(safe_next_url(request.args.get("next"), "/"))
    return a or b


# The object's own canonical address, a fixed site path in front of the
# value, and a Django form built over the whole request mapping.
def item_done(request):
    item = Item.objects.get(pk=request.POST["id"])
    # ok: python.open-redirect
    a = HttpResponseRedirect(item.get_absolute_url())
    # ok: python.open-redirect
    b = HttpResponseRedirect("/search/?%s" % request.GET.urlencode())
    # ok: python.open-redirect
    c = redirect(f"/items/{request.args['id']}")
    form = ItemForm(request.POST)
    item = form.save()
    # ok: python.open-redirect
    d = HttpResponseRedirect(item.detail_url)
    return a or b or c or d


# The value still decides the host: it leads the format string, or comes
# through a Flask form over request.form.
def bounce_back():
    # ruleid: python.open-redirect
    a = redirect("%s/done" % request.args["base"])
    # ruleid: python.open-redirect
    b = redirect(f"{request.args['base']}/done")
    form = LoginForm(request.form)
    # ruleid: python.open-redirect
    c = redirect(form.next.data)
    return a or b or c


# The value is request input before the branch that checks it, so the other
# branch redirects to it unchecked.
def after_edit_unchecked(request):
    target = request.GET.get("next")
    if request.GET.get("extra"):
        if not is_safe_redirect(target):
            target = "/"
    # ruleid: python.open-redirect
    return dj_redirect(target)
