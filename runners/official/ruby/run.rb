# Runner for the OFFICIAL standardwebhooks Ruby reference library.
#
# Emits the runner protocol (one JSON object per line) so verify.py --compare
# can measure agreement between the reference library and this corpus. Run with
# a Ruby that meets the gem's >= 3.3 requirement:
#
#   RUBYLIB=~/github/sw-reference/libraries/ruby/lib \
#     /opt/homebrew/opt/ruby/bin/ruby runners/official/ruby/run.rb
#
# Two Ruby-specific wrinkles, both handled the way PR #397's own loader does:
#
#   1. The library reads Time.now with no injection point, so Time.now is
#      redefined to the corpus's fixed `now` before each vector. Same intent as
#      the Python/Node/Go runners: no verdict depends on the wall clock.
#
#   2. Webhook#verify runs JSON.parse(payload) AFTER the signature check
#      succeeds. The corpus contains non-JSON payloads (empty body, invalid
#      UTF-8, the digit-prefixed collision bodies), so a JSON::ParserError here
#      means verification already PASSED and the parse is incidental. It is
#      mapped to PASS, exactly as #397 stubs the parser in each example's scope.
#
# Verdict mapping, three-way like the other runners: WebhookVerificationError
# is a clean FAIL; any other unexpected error is a FAIL whose class is recorded,
# because rejecting malformed input and crashing on it are different findings.

require "json"
require "base64"
require "standardwebhooks"

ROOT = File.expand_path("../../..", __dir__)
CORPUS = JSON.parse(File.read(File.join(ROOT, "vectors.json")))

# --- Fixed clock -----------------------------------------------------------
$fixed_now = 0
class Time
  class << self
    alias_method :real_now, :now
    def now
      Time.at($fixed_now)
    end
  end
end

def decode_payload(vector)
  if (vector["payload_encoding"] || "utf8") == "base64"
    Base64.decode64(vector["payload"])
  else
    vector["payload"]
  end
end

def build_verifier(vector)
  consumer = vector["consumer"]
  if consumer["scheme"] == "symmetric"
    StandardWebhooks::Webhook.new(CORPUS["keys"][consumer["secret_ref"]]["whsec"])
  else
    keys = consumer["public_key_refs"].map { |ref| CORPUS["keys"][ref]["whpk"] }
    StandardWebhooks::WebhookAsymmetric.new(consumer["endpoint_id"], keys)
  end
end

def recompute(vector)
  # Producer-side check for symmetric produced_by entries, using the library's
  # own sign(). Asymmetric signing needs the private seed through a different
  # class; omitted, and the compare harness skips missing entries.
  out = {}
  headers = vector["headers"]
  header_msg_id = headers["webhook-id"] || headers["Webhook-Id"] || ""
  header_ts = headers["webhook-timestamp"] || headers["Webhook-Timestamp"] || ""
  vector["signature_entries"].each_with_index do |entry, index|
    produced = entry["produced_by"]
    next unless produced && produced["scheme"] == "symmetric"
    wh = StandardWebhooks::Webhook.new(CORPUS["keys"][produced["key_ref"]]["whsec"])
    msg_id = produced["msg_id"] || header_msg_id
    ts = produced["timestamp"] || header_ts
    body = produced.key?("payload") ? produced["payload"] : decode_payload(vector)
    begin
      out[index.to_s] = wh.sign(msg_id, ts, body)
    rescue => e
      out[index.to_s] = "SIGN_ERROR:#{e.class}"
    end
  end
  out
end

CORPUS["vectors"].each do |vector|
  $fixed_now = vector["now"]
  verdict = "FAIL"
  cls = "signature_mismatch"
  begin
    wh = build_verifier(vector)
    wh.verify(decode_payload(vector), vector["headers"])
    verdict = "PASS"
    cls = "ok"
  rescue StandardWebhooks::WebhookVerificationError
    verdict = "FAIL"
    cls = "signature_mismatch"
  rescue JSON::ParserError, EncodingError
    # Signature already matched; the post-verify JSON.parse is incidental, and
    # it is the only parse in the verify path, so a parser/encoding error here
    # can only arise after a successful match (invalid-utf8 and the digit-body
    # collision vectors reach it). Map to PASS.
    verdict = "PASS"
    cls = "ok"
  rescue => e
    verdict = "FAIL"
    cls = "error:#{e.class}"
  end
  puts JSON.generate({ "id" => vector["id"], "verdict" => verdict, "class" => cls, "recomputed" => recompute(vector) })
end
