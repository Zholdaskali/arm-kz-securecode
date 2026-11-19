// Inert fixture: never built or executed.
import javax.crypto.Cipher;
class DesUnsafe2 { Object cipher() throws Exception { return Cipher.getInstance("DES/ECB/PKCS5Padding"); } }
