// Inert fixture: never built or executed.
import javax.crypto.Cipher;
class Rc4Safe2 { Object cipher() throws Exception { return Cipher.getInstance("ChaCha20-Poly1305"); } }
