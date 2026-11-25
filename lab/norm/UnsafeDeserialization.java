package demo;
import javax.servlet.http.HttpServletRequest;
import java.io.ObjectInputStream;
public class UnsafeDeserialization {
    // DESER-01: native Java objects reconstructed from HTTP input.
    public Object load(HttpServletRequest request) throws Exception {
        ObjectInputStream stream = new ObjectInputStream(request.getInputStream());
        Object value = stream.readObject();
        return value;
    }
}
