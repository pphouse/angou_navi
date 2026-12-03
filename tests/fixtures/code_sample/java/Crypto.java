class Crypto {
  void f() throws Exception {
    Cipher c = Cipher.getInstance("AES");
    Cipher r = Cipher.getInstance("RSA/ECB/PKCS1Padding");
    MessageDigest md = MessageDigest.getInstance("SHA-1");
    Signature s = Signature.getInstance("SHA256withECDSA");
    KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
    kpg.initialize(3072);
    Mac m = Mac.getInstance("HmacSHA256");
  }
}
