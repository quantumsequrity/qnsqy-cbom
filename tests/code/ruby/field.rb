# frozen_string_literal: true

require "openssl"

module Field
  ALGO = "aes-128-ecb"
  DIGESTS = { md5: Digest::MD5, sha1: OpenSSL::Digest::SHA1 }.freeze # expect: MD5, SHA-1

  def self.seal(data, key, mode: :cbc)
    cipher = OpenSSL::Cipher::Cipher.new(ALGO).encrypt # expect: AES-128-ECB
    cipher.key = key
    etag = %("#{Digest::MD5.hexdigest(data)}") # not-seen: MD5
    OpenSSL::HMAC.hexdigest("md5", key, data) unless etag.empty? # expect: HMAC-MD5
    OpenSSL::Cipher.new "des3" # expect: 3DES
    OpenSSL::PKey::RSA.generate 2048 # expect: RSA-2048
    cipher.update(data) + cipher.final
  end

  def digest = :md5
end
