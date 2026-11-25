package demo;
import javax.servlet.http.HttpServletRequest;
public class DeserializationQualifiedGap {
    // GAP-DESER-FQ: native Java objects reconstructed from HTTP input.
    public Object load(HttpServletRequest request) throws Exception {
        java.io.ObjectInputStream stream = new java.io.ObjectInputStream(request.getInputStream());
        Object value = stream.readObject();
        return value;
    }
}
