# frozen_string_literal: true

require 'bundler'
Bundler.setup(:default, :test)
require 'pry-byebug'

require 'simplecov'
SimpleCov.start do # Must come before application code is loaded
  add_filter ['/initialize/', '/scripts/', '/spec/', '/util/', '/lib/http.rb']
end
if ENV['CI']
  require 'simplecov-cobertura'
  SimpleCov.formatter = SimpleCov::Formatter::CoberturaFormatter # Format for Codecov by Sentry
end

require_relative "../lib/toolkit"

require "timecop"
require 'vcr'
require 'webmock/rspec'
require 'fileutils'

RSpec.configure do |config|
  # Use the GitHub Annotations formatter for CI
  if ENV['GITHUB_ACTIONS'] == 'true'
    require 'rspec/github'
    config.add_formatter RSpec::Github::Formatter
  end

  config.before(:each) do
    # Use WebMock to stub Faraday HTTP requests
    require 'webmock/rspec'
    stub_request(:any, 'http://169.254.169.254/latest/metadata/').to_timeout
  end
end

VCR.configure do |config|
  config.cassette_library_dir = "spec/fixtures/vcr_cassettes"
  config.hook_into :webmock
  config.allow_http_connections_when_no_cassette = false
  %w[
    AWS_ACCESS_KEY_ID
    AWS_SECRET_ACCESS_KEY
    GITHUB_TOKEN
    SNYK_API_TOKEN
  ].each do |key|
    config.filter_sensitive_data("<#{key}>") { ENV[key] }
  end

  # Never record real credentials in cassettes (PLAT-4449: a Cylera JWT was recorded in cylera.yml).
  # The env list above only covers known variables; this scrubs every auth header and token-like JSON
  # field of any connector when a cassette is (re)recorded. Playback is unaffected: requests are matched
  # by method and URI only.
  sensitive_headers = /\A(authorization|proxy-authorization|x-api-key|x-api-token|x-auth-token|x-risk-token|x-amz-security-token|api-key|cookie|set-cookie)\z/i
  # Key names, snake_case and camelCase (access_token / accessToken ...): optional underscore, case-insensitive
  sensitive_keys = "token|access_?token|refresh_?token|id_?token|api_?key|api_?token|client_?secret|private_?key|authorization|secret|password"
  sensitive_json = /"(#{sensitive_keys})"\s*:\s*"(?:[^"\\]|\\.)*"/i
  # OAuth token exchanges send application/x-www-form-urlencoded bodies
  sensitive_form = /(\A|&)(#{sensitive_keys})=[^&]*/i
  # AWS STS / IAM XML responses (2023: temporary credentials were recorded in aws_sts.yml)
  sensitive_xml = %r{<(AccessKeyId|SecretAccessKey|SessionToken)>[^<]*</\1>}
  config.before_record do |interaction|
    [interaction.request, interaction.response].each do |message|
      message.headers.each_key do |name|
        message.headers[name] = ["<REDACTED>"] if name.match?(sensitive_headers)
      end
      body = message.body
      next unless body.is_a?(String) && body.valid_encoding?

      body = body.gsub(sensitive_json) { "\"#{Regexp.last_match(1)}\":\"<REDACTED>\"" }
      body = body.gsub(sensitive_xml) { "<#{Regexp.last_match(1)}><REDACTED></#{Regexp.last_match(1)}>" }
      body = body.gsub(sensitive_form) { "#{Regexp.last_match(1)}#{Regexp.last_match(2)}=<REDACTED>" } unless body.lstrip.start_with?("{", "[", "<")
      message.body = body
    end
  end

  # Ensure the log directory exists
  FileUtils.mkdir_p("log")
  config.debug_logger = File.open("log/vcr_debug.log", "w")
end

module Kenna
  module Toolkit
    module KdiAccumulatorSpy
      attr_reader :vuln_defs, :assets

      def clear_data_arrays; end
    end
  end
end

aws_credentials_class = begin
  "Aws::Credentials".constantize
rescue StandardError
  nil
end
if aws_credentials_class
  module Aws
    class Credentials
      # I want to test equality in specs, but the AWS CLI doesn't define it properly
      def ==(other)
        to_yaml == other.to_yaml
      end
    end
  end
end
