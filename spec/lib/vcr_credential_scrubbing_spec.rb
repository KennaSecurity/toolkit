# frozen_string_literal: true

require 'rspec_helper'

# PLAT-4449: cassettes must never contain real credentials (see the before_record hook in spec/rspec_helper.rb).
RSpec.describe "VCR credential scrubbing" do
  let(:request) do
    VCR::Request.new(
      :post,
      "https://api.example.test/login",
      '{"username":"user","password":"secret-pass","api_key":"key-123"}',
      { "Authorization" => ["Bearer real-token"], "X-Risk-Token" => ["kenna-token"], "X-API-TOKEN" => ["edgescan-token"], "Content-Type" => ["application/json"] }
    )
  end
  let(:response) do
    VCR::Response.new(
      VCR::ResponseStatus.new(200, "OK"),
      { "Set-Cookie" => ["session=abc"], "Content-Type" => ["application/json"] },
      '{"token": "eyJhbGciOiJIUzI1NiJ9.e30.sig", "accessToken": "abc", "clientSecret": "def", "name": "kept"}',
      "1.1"
    )
  end
  # Hooks receive the HookAware wrapper (filter_sensitive_data hooks call #filter! on it).
  let(:interaction) { VCR::HTTPInteraction::HookAware.new(VCR::HTTPInteraction.new(request, response)) }

  # Tag-filtered hooks read cassette.tags, so pass a cassette stand-in with no tags.
  before { VCR.configuration.invoke_hook(:before_record, interaction, double("cassette", tags: [])) }

  it "redacts auth and cookie headers and keeps the others" do
    expect(request.headers["Authorization"]).to eq(["<REDACTED>"])
    expect(request.headers["X-Risk-Token"]).to eq(["<REDACTED>"])
    expect(request.headers["X-API-TOKEN"]).to eq(["<REDACTED>"])
    expect(response.headers["Set-Cookie"]).to eq(["<REDACTED>"])
    expect(request.headers["Content-Type"]).to eq(["application/json"])
  end

  it "redacts token-like JSON fields and keeps the others" do
    expect(request.body).to eq('{"username":"user","password":"<REDACTED>","api_key":"<REDACTED>"}')
    expect(response.body).to eq('{"token":"<REDACTED>", "accessToken":"<REDACTED>", "clientSecret":"<REDACTED>", "name": "kept"}')
  end
end
