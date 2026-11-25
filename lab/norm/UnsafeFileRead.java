package demo;

import javax.servlet.http.HttpServletRequest;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

public class SafeFileRead {

    private static final Map<String, Path> ALLOWED_FILES = Map.of(
        "report", Path.of("/app/documents/report.pdf"),
        "manual", Path.of("/app/documents/manual.pdf")
    );

    public InputStream read(HttpServletRequest request)
            throws Exception {

        String id = request.getParameter("file");

        if (id == null || !ALLOWED_FILES.containsKey(id)) {
            throw new IllegalArgumentException("Invalid file");
        }

        return Files.newInputStream(ALLOWED_FILES.get(id));
    }
}