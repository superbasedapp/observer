require "fileutils"

class DownloadsController < ApplicationController
  BASE = "/srv/uploads"

  def show
    name = params[:name]
    # ruleid: ruby.path-traversal-request
    send_file File.join(BASE, name)
    # ruleid: ruby.path-traversal-request
    data = File.read("#{BASE}/#{params[:file]}")
    # ruleid: ruby.path-traversal-request
    File.open(Rails.root.join("storage", params[:path]), "rb") { |f| f.read }
    # ruleid: ruby.path-traversal-request
    FileUtils.rm_rf(BASE + "/" + cookies[:workspace])
    # ruleid: ruby.path-traversal-request
    lines = IO.readlines(request.params["log"])
    # ruleid: ruby.path-traversal-request
    render file: "/srv/pages/#{params[:page]}"
    [data, lines]
  end

  def safe
    # ok: ruby.path-traversal-request
    send_file File.join(BASE, File.basename(params[:name]))
    # ok: ruby.path-traversal-request
    data = File.read("#{BASE}/report-#{params[:id].to_i}.csv")
    # ok: ruby.path-traversal-request
    File.write(File.join(BASE, "upload.bin"), params[:body])
    # ok: ruby.path-traversal-request
    File.open(File.join(BASE, "index.json")).read
    data
  end

  # A record looked up by the value, an uploaded file's temporary path, an
  # option that only sizes the file, and a constant table read with the value.
  def stored
    doc = Document.find(params[:id])
    # ok: ruby.path-traversal-request
    send_file doc.file_path
    # ok: ruby.path-traversal-request
    rows = File.readlines(params[:upload].path)
    upload = params[:attachment]
    # ok: ruby.path-traversal-request
    body = File.read(upload.tempfile)
    # ok: ruby.path-traversal-request
    send_file @photo.thumbnail(size: params[:size])
    # ok: ruby.path-traversal-request
    send_file REPORTS[params[:kind]]
    [rows, body]
  end

  # The expanded path is checked to stay under the base directory.
  def under_base
    path = File.expand_path(params[:name], BASE)
    raise ActionController::RoutingError, "not found" unless path.start_with?(BASE + "/")
    # ok: ruby.path-traversal-request
    send_file path
  end

  def under_base_resolved
    path = Pathname.new(BASE).join(params[:name]).realpath
    if path.to_s.start_with?(BASE + "/")
      # ok: ruby.path-traversal-request
      send_file path
    end
  end

  # A prefix check on a path that was never expanded, an option that names
  # the file, and the path of a parsed URL still carry the value.
  def unsafe
    path = File.join(BASE, params[:name])
    raise ActionController::RoutingError, "not found" unless path.start_with?(BASE)
    # ruleid: ruby.path-traversal-request
    send_file path
    # ruleid: ruby.path-traversal-request
    send_file @store.locate(name: params[:name])
    # ruleid: ruby.path-traversal-request
    File.read(URI.parse(params[:source]).path)
  end

  # The program's own values, not request input.
  def cleanup(dir)
    # ok: ruby.path-traversal-request
    FileUtils.rm_rf(File.join(BASE, dir))
  end
end
