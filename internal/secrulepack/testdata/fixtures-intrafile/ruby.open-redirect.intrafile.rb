# Cross-function taint in one file (--taint-intrafile): the request value is
# handed to a helper that holds the sink, or a helper returns it.
class ReturnsController < ApplicationController
  def index
    use_value(params_value)
    # ruleid: ruby.open-redirect
    @a = redirect_to wanted
  end

  def show
    # ok: ruby.open-redirect
    @b = redirect_to cleaned(params[:return_to])
  end

  private

  def params_value
    params[:return_to]
  end

  def use_value(value)
    # ruleid: ruby.open-redirect
    redirect_to value
  end

  def wanted
    params[:return_to]
  end

  # The sanitizer sits in the helper.
  def cleaned(value)
    CGI.escape(value)
  end

  # The helper checks the target and falls back to a route.
  def checked_target(value)
    return root_path unless valid_redirect_url?(value)
    value
  end

  def go
    # ok: ruby.open-redirect
    @c = redirect_to checked_target(params[:return_to])
  end
end
