require 'digest'
require 'openssl'

# Digest::MD5.hexdigest(data)
DESCRIPTION = "Digest::MD5.hexdigest(data)"
NAME = 'des-ecb'

class Legacy
  def hashes(data)
    a = Digest::MD5.hexdigest(data) # expect: MD5
    b = Digest::SHA1.new # expect: SHA-1
    c = OpenSSL::Digest.new('SHA256') # expect: SHA-256
    d = OpenSSL::Digest::SHA1.new # expect: SHA-1
    [a, b, c, d]
  end

  def ciphers(name)
    a = OpenSSL::Cipher.new('des-ede3-cbc') # expect: 3DES-CBC
    b = OpenSSL::Cipher.new(NAME) # expect: DES-ECB
    c = OpenSSL::Cipher.new(name) # expect: Unknown (chosen at run time)
    d = OpenSSL::Cipher::AES.new(128, :CBC) # expect: AES-128-CBC
    [a, b, c, d]
  end

  def tags(key, data)
    OpenSSL::HMAC.hexdigest('SHA1', key, data) # expect: HMAC-SHA-1
    OpenSSL::HMAC.digest(OpenSSL::Digest.new('md5'), key, data) # expect: HMAC-MD5
    OpenSSL::PKey::RSA.new(1024) # expect: RSA-1024
  end

  def traps(md5)
    puts "the #{md5} of OpenSSL::Cipher.new('rc4')"
    text = <<~EOS
      Digest::MD5.hexdigest(data)
    EOS
    self.sha1(text)
  end

  def sha1(text)
    text
  end
end

=begin
Digest::SHA1.hexdigest('x')
=end
