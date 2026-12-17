import java.io.File;
import java.io.FileInputStream;
import java.nio.file.Path;
import java.nio.file.Paths;
import javax.servlet.http.HttpServletRequest;
import org.apache.commons.io.FilenameUtils;

// Cross-function taint in one file (--taint-intrafile): the value from the
// web request is handed to a helper that opens it.
class Downloads {
    FileInputStream open(String name) throws Exception {
        // ruleid: java.path-traversal-request
        return new FileInputStream(new File(name));
    }

    FileInputStream download(HttpServletRequest request) throws Exception {
        return open(request.getParameter("name"));
    }

    String requestedPath(HttpServletRequest request) {
        return request.getParameter("path");
    }

    boolean remove(HttpServletRequest request) {
        // ruleid: java.path-traversal-request
        return new File(requestedPath(request)).delete();
    }

    // The sanitizer sits in the helper: the name is reduced to its last
    // path element before the caller opens it.
    String plainName(String name) {
        return FilenameUtils.getName(name);
    }

    FileInputStream downloadPlain(HttpServletRequest request) throws Exception {
        // ok: java.path-traversal-request
        return new FileInputStream(new File(plainName(request.getParameter("name"))));
    }

    // The check sits in the helper: the path is normalized and kept under
    // the base directory before the caller opens it.
    Path inside(String name) {
        Path base = Paths.get("/srv/files");
        Path target = base.resolve(name);
        if (!target.normalize().startsWith(base)) {
            throw new IllegalArgumentException("outside the base directory");
        }
        return target;
    }

    FileInputStream downloadInside(HttpServletRequest request) throws Exception {
        // ok: java.path-traversal-request
        return new FileInputStream(inside(request.getParameter("name")).toFile());
    }
}
