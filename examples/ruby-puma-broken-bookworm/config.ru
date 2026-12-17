# A minimal Rack application. Rails, Sinatra or Hanami apps run on Puma the
# same way; TLS is handled by Puma, so the framework does not matter.
run ->(env) { [200, { "content-type" => "text/plain" }, ["hello from Ruby #{RUBY_VERSION}\n"]] }
