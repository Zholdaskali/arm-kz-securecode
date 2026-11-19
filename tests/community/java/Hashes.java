// Inert scan fixture; never compiled or executed.
class Hashes {
  Object weak() throws Exception {
    // ruleid: use-of-md5
    return java.security.MessageDigest.getInstance("MD5");
  }
  Object strong() throws Exception {
    // ok: use-of-md5
    return java.security.MessageDigest.getInstance("SHA-256");
  }
}
