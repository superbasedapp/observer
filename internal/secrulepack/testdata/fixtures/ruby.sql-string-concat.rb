class UsersController < ApplicationController
  def search
    name = params[:name]
    # ruleid: ruby.sql-string-concat
    @users = User.where("name = '#{name}'")
    # ruleid: ruby.sql-string-concat
    @more = User.order(params[:sort] + " DESC")
    # ruleid: ruby.sql-string-concat
    rows = ActiveRecord::Base.connection.execute("SELECT * FROM users WHERE id = " + params[:id])
    # ruleid: ruby.sql-string-concat
    User.find_by_sql("SELECT * FROM users WHERE email = '#{params[:email]}'")
    # ok: ruby.sql-string-concat
    @ok = User.where("name = ?", params[:name])
    # ok: ruby.sql-string-concat
    @ok2 = User.where(name: params[:name])
    # ok: ruby.sql-string-concat
    @ok5 = User.where(["token = ?", params[:token]]).first
    # ok: ruby.sql-string-concat
    @ok6 = User.where(name: "a").or(User.where(url: params[:url]))
    # ok: ruby.sql-string-concat
    @ok7 = User.find_by(params)
    # ok: ruby.sql-string-concat
    @ok3 = User.where("id = #{params[:id].to_i}")
    # ok: ruby.sql-string-concat
    @ok4 = User.where("name = #{User.connection.quote(params[:name])}")
    render json: [@users, @more, rows, @ok, @ok2, @ok3, @ok4]
  end

  def lookup
    conn = PG.connect(dbname: "app")
    # ruleid: ruby.sql-string-concat
    conn.exec("SELECT * FROM t WHERE c = '#{cookies[:pref]}'")
    # ruleid: ruby.sql-string-concat
    DB.fetch("SELECT * FROM t WHERE c = '#{request.params["c"]}'")
  end

  # exists? reads a string as a primary key, hash conditions and values
  # beside bind placeholders are bound, a collection's size is a number.
  def conditions
    # ok: ruby.sql-string-concat
    found = User.exists?(params[:id])
    # ok: ruby.sql-string-concat
    on = FeatureFlags.exists?(params[:flag])
    # ok: ruby.sql-string-concat
    a = User.where("users.name" => params[:name])
    # ok: ruby.sql-string-concat
    b = User.order(sort_column => params[:dir])
    opts = { email: params[:email] }
    # ok: ruby.sql-string-concat
    c = User.find_by(opts)
    # ok: ruby.sql-string-concat
    d = User.joins(SqlFragment.build("LEFT JOIN t ON t.user_id IN (?)", params[:ids]))
    # ok: ruby.sql-string-concat
    e = User.where("id IN (#{(["?"] * params[:ids].size).join(", ")})", *params[:ids])
    [found, on, a, b, c, d, e]
  end

  # A value read from a constant table, and a value checked against an
  # allow-list.
  def sorted
    # ok: ruby.sql-string-concat
    a = User.order(Arel.sql(ORDER_CLAUSES.fetch(params[:sort])))
    col = params[:col]
    raise ActionController::BadRequest unless SORTABLE_COLUMNS.include?(col)
    # ok: ruby.sql-string-concat
    b = User.order(col)
    if %w[name created_at].include?(params[:by])
      # ok: ruby.sql-string-concat
      c = User.order("#{params[:by]} DESC")
    end
    dir = params[:dir]
    # ok: ruby.sql-string-concat
    d = User.order("name #{SORT_DIRECTIONS.include?(dir) ? dir : 'ASC'}")
    [a, b, c, d]
  end

  # The value still reaches the SQL text.
  def still_pasted
    # ruleid: ruby.sql-string-concat
    a = User.where("name = '%{n}'" % { n: params[:n] })
    # ruleid: ruby.sql-string-concat
    b = User.where("a = ? AND b = '#{params[:b]}'", params[:a])
    if %w[name email].include?(params[:col])
      # ruleid: ruby.sql-string-concat
      c = User.order(params[:other])
    end
    col = params[:column]
    # A substring test on a string, not a list of columns.
    raise ActionController::BadRequest unless "name,email".include?(col)
    # ruleid: ruby.sql-string-concat
    d = User.order(col)
    [a, b, c, d]
  end

  # The program's own values, not request input.
  def report(column)
    # ok: ruby.sql-string-concat
    User.where("#{column} IS NOT NULL")
  end
end
