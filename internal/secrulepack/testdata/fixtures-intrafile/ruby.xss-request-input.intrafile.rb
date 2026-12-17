# Cross-function taint in one file (--taint-intrafile): the request value is
# handed to a helper that holds the sink, or a helper returns it.
class PagesController < ApplicationController
  def index
    use_value(params_value)
    # ruleid: ruby.xss-request-input
    @a = "<p>#{wanted}</p>".html_safe
  end

  def show
    # ok: ruby.xss-request-input
    @b = "<p>#{cleaned(params[:title])}</p>".html_safe
  end

  def section
    # ok: ruby.xss-request-input
    @c = "<div class=\"#{slug_of(params[:section])}\"></div>".html_safe
  end

  private

  def params_value
    params[:title]
  end

  def use_value(value)
    # ruleid: ruby.xss-request-input
    "<p>#{value}</p>".html_safe
  end

  def wanted
    params[:title]
  end

  # The sanitizer sits in the helper.
  def cleaned(value)
    ERB::Util.html_escape(value)
  end

  # The helper strips the value to a slug.
  def slug_of(value)
    value.to_s.downcase.gsub(/[^a-z0-9_-]/, "")
  end
end
