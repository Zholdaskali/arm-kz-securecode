// Inert fixture: never built or executed.
import javax.crypto.Cipher;
class DesSafeVariable { Object cipher() throws Exception { String alg="AES/GCM/NoPadding"; return Cipher.getInstance(alg); } }
