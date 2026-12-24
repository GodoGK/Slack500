require 'rubygems'
require 'cgi'
require 'logger' # 古い activesupport を新しい Ruby で読むときの NameError 回避
require 'active_support'
require "slack_500/version"

module Slack500

  class Error < StandardError;
  end

  ROOT_PATH = File.expand_path "../../", __FILE__

  # Rails (railties) が居る環境でだけ rake タスクを登録する。
  # 素の Ruby からの require (gem 単体の spec 等) でも読み込めるようにガード
  if defined?(::Rails::Application) && ::Rails::Application.respond_to?(:rake_tasks)
    module ::Rails
      class Application
        rake_tasks do
          Dir[File.join(ROOT_PATH, "/lib/tasks/", "**/*.rake")].each do |file|
            load file
          end
        end
      end
    end
  end

  def self.setup
    yield self
  end

  mattr_accessor :pretext
  @@pretext = nil

  mattr_accessor :title
  @@title = nil

  mattr_accessor :color
  @@color = nil

  mattr_accessor :footer
  @@footer = nil

  mattr_accessor :webhook_url
  @@webhook_url = nil

  # 通知本文から秘密情報を取り除くためのマスク定義 (TelephoneDance issue #461)
  FILTER_MASK = '[FILTERED]'.freeze
  SENSITIVE_KEY_PATTERN = /authorization|api[_-]?key|access[_-]?token|refresh[_-]?token|token|password|passwd|secret|cookie|session[_-]?id/i
  SENSITIVE_VALUE_PATTERNS = [
    /Bearer\s+[A-Za-z0-9\-._~+\/=]{8,}/i,
    /Basic\s+[A-Za-z0-9+\/=]{8,}/i,
    /\bsk-[A-Za-z0-9_\-]{10,}/,
    /\b[0-9a-f]{32}\b/,
  ].freeze

  def self.mask(text)
    masked = text.to_s.dup
    SENSITIVE_VALUE_PATTERNS.each { |pattern| masked.gsub!(pattern, FILTER_MASK) }
    masked.gsub!(/("?)(#{SENSITIVE_KEY_PATTERN.source})\1(\s*(?:=>|=|:)\s*)(["']?)([^"',\s}&\]]+)/i) do
      "#{$1}#{$2}#{$1}#{$3}#{$4}#{FILTER_MASK}"
    end
    masked
  end

  # Hash / Array を再帰的にたどり、秘密情報らしいキーの値を伏せ、文字列値をマスク・切り詰める
  def self.filter_params(value)
    case value
    when Hash
      value.each_with_object({}) do |(k, v), filtered|
        filtered[k] = k.to_s.match?(SENSITIVE_KEY_PATTERN) ? FILTER_MASK : filter_params(v)
      end
    when Array
      value.map { |v| filter_params(v) }
    when String
      truncate(mask(value), 100)
    else
      value
    end
  end

  def self.post (request, exception, params = {})
    url = self.webhook_url
    begin
      uri = URI.parse(url)
    rescue
      Rails.logger.error '** Slack500:: invalid Webhook URL.'
      return
    end

    bullet = ':black_small_square:'
    text = "#{mask(exception.message)}\n\n"

    text += "#{bullet}*Request*\n*#{request.method}* #{request.url}\n\n"
    text += "#{bullet}*User Agent*\n#{request.user_agent}\n\n"
    text += "#{bullet}*IP*\n#{request.remote_ip}\n\n"
    text += "#{bullet}*Query*\n#{filter_params(request.query_parameters)}\n\n" unless request.query_parameters.empty?

    request.body.rewind
    body_text = request.body.read

    begin
      if body_text.present?
        # JSON ボディも必ずフィルタを通す (以前は生のまま通知していた)
        body = filter_params(JSON.parse(body_text))
      end
    rescue => e
      if body_text.present?
        body_params = {}
        body_text.split('&').each do |param|
          kv = param.split("=")
          if kv.length == 2
            if kv[0].downcase.match?(SENSITIVE_KEY_PATTERN)
              body_params[CGI.unescape(kv[0])] = FILTER_MASK
            elsif kv[0] != 'utf8'
              body_params[CGI.unescape(kv[0])] = truncate(mask(CGI.unescape(kv[1]).force_encoding('UTF-8')),100)
            end
          end
        end
        if body_params.empty?
          body = truncate(mask(body_text), 500)
        else
          body = body_params
        end
      end
    end

    text += "#{bullet}*Body*\n#{body}\n\n" unless body.nil?
    text += "#{bullet}*Backtrace*\n#{exception.backtrace.map {|s| "`#{s.gsub('`', '').gsub("'", '').gsub(Rails.root.to_s, '')}`"}.join("\n")}"
    text = text.force_encoding('UTF-8')
    default_params = {
        pretext: self.pretext,
        title: self.title,
        color: self.color,
        footer: self.footer
    }

    attachments = default_params.merge(params)
    attachments[:text] = text
    attachments[:title] = "#{request.parameters[:controller]}##{request.parameters[:action]} - #{attachments[:title]}"

    params = {
        attachments: [attachments]
    }

    begin
      http = Net::HTTP.new(uri.host, uri.port)
      http.use_ssl = true
      http.start do
        request = Net::HTTP::Post.new(uri.path)
        request.set_form_data(payload: params.to_json)
        http.request(request)
      end
    rescue => e
      Rails.logger.error "** Slack500:: #{e.full_message}."
    end
  end

  private
  def self.truncate(string, max)
    string.length > max ? "#{string[0...max]}..." : string
  end

end
