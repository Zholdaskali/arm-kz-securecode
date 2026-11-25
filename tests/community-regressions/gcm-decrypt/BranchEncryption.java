import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
class BranchEncryption { void run(SecretKeySpec key, byte[] iv, byte[] data, boolean flag) throws Exception { Cipher c=Cipher.getInstance("AES/GCM/NoPadding"); if(flag) { c.init(Cipher.DECRYPT_MODE,key,new GCMParameterSpec(128,iv)); } else { c.init(Cipher.ENCRYPT_MODE,key,new GCMParameterSpec(128,iv)); } } }
