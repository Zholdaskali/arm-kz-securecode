// Inert fixture: never built or executed.
import javax.crypto.Cipher;
class DesUnsafe1 { Object cipher() throws Exception { return Cipher.getInstance("DES/CBC/PKCS5Padding"); } }
