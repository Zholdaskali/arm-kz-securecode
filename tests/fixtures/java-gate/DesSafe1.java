// Inert fixture: never built or executed.
import javax.crypto.Cipher;
class DesSafe1 { Object cipher() throws Exception { return Cipher.getInstance("AES/CBC/PKCS5Padding"); } }
