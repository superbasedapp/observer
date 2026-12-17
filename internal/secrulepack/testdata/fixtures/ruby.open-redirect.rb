class SessionsController < ApplicationController
  def create
    target = params[:return_to]
    # ruleid: ruby.open-redirect
    redirect_to target
  end

  def back
    # ruleid: ruby.open-redirect
    redirect_back fallback_location: params[:fallback]
  end

  def cookie
    # ruleid: ruby.open-redirect
    redirect_to "#{cookies[:origin]}/welcome"
  end

  def safe
    # ok: ruby.open-redirect
    redirect_to "/items/#{params[:id]}"
    # ok: ruby.open-redirect
    redirect_to params[:return_to], allow_other_host: false
    # ok: ruby.open-redirect
    redirect_to url_for(controller: "items", action: "show", id: params[:id])
    # ok: ruby.open-redirect
    redirect_to "https://shop.example.com/cart?item=#{params[:item]}"
    # ok: ruby.open-redirect
    redirect_to edit_admin_item_path(params[:id])
    item = Item.find(params[:id])
    # ok: ruby.open-redirect
    redirect_to item
  end

  # The program's own values, not request input.
  def home(path)
    # ok: ruby.open-redirect
    redirect_to path
  end
end

# Values that cannot choose the host.
class ReturnsController < ApplicationController
  # A local variable that happens to be named params and holds a hash the
  # code built.
  def deep_link
    params = { token: current_user.login_token, url: app_link_base }
    # ok: ruby.open-redirect
    redirect_to params[:url]
  end

  def app_link
    params = { token: current_user.login_token }.to_query
    # ok: ruby.open-redirect
    redirect_to app_link_base + params
  end

  # A fixed path built first, values after a literal path segment or a
  # literal query mark, and a value after a route helper's query mark.
  def start
    target = "/auth/start?#{URI.encode_www_form(state: params[:state])}"
    # ok: ruby.open-redirect
    redirect_to target
    # ok: ruby.open-redirect
    redirect_to "#{Site.base_path}/tags/#{params[:tag]}"
    query = { page: 2, sort: params[:sort] }.to_query
    # ok: ruby.open-redirect
    redirect_to "#{@topic.url}?#{query}"
    # ok: ruby.open-redirect
    redirect_to sign_in_url + "?" + cookies[:payload]
  end

  # The referer, Rails's url_from, a mounted app's route helper and a
  # constant table read with a request key.
  def back_again
    # ok: ruby.open-redirect
    redirect_to request.referer
    # ok: ruby.open-redirect
    redirect_to request.headers["Referer"]
    # ok: ruby.open-redirect
    redirect_to url_from(params[:return_to]) || root_path
    # ok: ruby.open-redirect
    redirect_to main_app.order_url(params[:id])
    # ok: ruby.open-redirect
    redirect_to LANDING_PAGES[params[:page]]
    pages = LANDING_PAGES.merge(PARTNER_PAGES)
    # ok: ruby.open-redirect
    redirect_to pages[params[:page]]
  end

  # A value under an option that cannot set the host.
  def download
    # ok: ruby.open-redirect
    redirect_to @report.url(disposition: params[:disposition]), allow_other_host: true
    # ok: ruby.open-redirect
    redirect_to(defaults.merge({ page: params[:page] }))
  end

  # A check named for the redirect target, on the value or on its parsed URI.
  def checked
    return head(:bad_request) unless valid_return_url?(params[:return_to])
    # ok: ruby.open-redirect
    redirect_to params[:return_to]
  end

  def checked_inline
    target = params[:return_to]
    # ok: ruby.open-redirect
    redirect_to(safe_redirect_path?(target) ? target : root_path)
  end

  def checked_uri
    target = root_path
    wanted = cookies[:after_login]
    uri = URI.parse(wanted)
    if trusted_redirect_host?(uri)
      target = wanted
    end
    # ok: ruby.open-redirect
    redirect_to target, allow_other_host: true
  end

  # The value still decides the host.
  def leaks
    # ruleid: ruby.open-redirect
    redirect_to build_link(url: params[:url])
    # ruleid: ruby.open-redirect
    redirect_to "#{Site.base_path}/#{params[:path]}"
    # ruleid: ruby.open-redirect
    redirect_to params.merge(host: "partner.example.com")
    log_attempt(params[:next])
    # ruleid: ruby.open-redirect
    redirect_to params[:next]
  end
end

# Sinatra.
class App < Sinatra::Base
  get "/out" do
    # ruleid: ruby.open-redirect
    redirect params["u"]
  end

  get "/in" do
    # ok: ruby.open-redirect
    redirect "/dashboard?tab=#{params["tab"]}"
  end
end
