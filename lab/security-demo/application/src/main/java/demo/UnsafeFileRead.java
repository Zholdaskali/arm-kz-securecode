package demo;
import javax.servlet.http.HttpServletRequest;
public class UnsafeFileRead {
    // PATH-01: client selects an arbitrary local path.
    public java.io.InputStream read(HttpServletRequest request) throws Exception {
        String path = request.getParameter("path");
        java.io.FileInputStream stream = new java.io.FileInputStream(path);
        return stream;
    }
}
