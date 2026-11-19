// Inert fixture: never built or executed.
import javax.crypto.Cipher;
class DesSafe3 { Object cipher() throws Exception { return Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding"); } }
