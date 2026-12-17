class SearchController < ApplicationController
  helper_method :highlighted

  def show
    q = params[:q]
    # ruleid: ruby.xss-request-input
    @banner = "<p>Results for #{q}</p>".html_safe
    # ruleid: ruby.xss-request-input
    render html: "<h1>#{params[:title]}</h1>".html_safe
  end

  def preview
    # ruleid: ruby.xss-request-input
    render inline: "<div>#{cookies[:note]}</div>"
  end

  def highlighted
    # ruleid: ruby.xss-request-input
    view_context.raw(params[:snippet])
  end

  def safe
    # ok: ruby.xss-request-input
    @banner = "<p>Results for #{ERB::Util.html_escape(params[:q])}</p>".html_safe
    # ok: ruby.xss-request-input
    @body = sanitize(params[:body]).html_safe
    # ok: ruby.xss-request-input
    render plain: params[:q]
    # ok: ruby.xss-request-input
    @state = json_escape(params[:state].to_json).html_safe
  end

  # The program's own values, not request input.
  def badge(label)
    # ok: ruby.xss-request-input
    "<span class=\"badge\">#{label}</span>".html_safe
  end

  TEMPLATES = { "list" => "<ul><%= @items.size %></ul>", "grid" => "<div></div>" }.freeze

  # The request value only picks a record or a table entry.
  def stored
    page = Page.find(params[:id])
    # ok: ruby.xss-request-input
    @intro = "<p>#{page.intro}</p>".html_safe
    draft = page.drafts.find_by(number: params[:draft])
    # ok: ruby.xss-request-input
    @draft = raw(draft.body)
    # ok: ruby.xss-request-input
    render inline: TEMPLATES[params[:layout]]
  end

  # The request value is cut down to a slug before it reaches the markup.
  def anchor
    slug = params[:section].to_s.gsub(/[^a-z0-9_\-]/, "")
    # ok: ruby.xss-request-input
    @anchor = "<a id=\"#{slug}\"></a>".html_safe
    # ok: ruby.xss-request-input
    @tag = "<span class=\"#{params[:tone].gsub(/[^\w-]/, '')}\"></span>".html_safe
  end

  def leaks
    # ruleid: ruby.xss-request-input
    @tip = I18n.t("help.#{params[:topic]}").html_safe
    # ruleid: ruby.xss-request-input
    @note = params[:note].to_s.gsub(/<script>/i, "").html_safe
    # ruleid: ruby.xss-request-input
    @mark = params[:mark].to_s.gsub(/[^a-z<>\/]/, "").html_safe
    # ruleid: ruby.xss-request-input
    @pick = params[:tags].find { |t| t.start_with?("x") }.html_safe
    # ruleid: ruby.xss-request-input
    @label = (TEMPLATES[params[:layout]] || params[:layout]).html_safe
  end
end
