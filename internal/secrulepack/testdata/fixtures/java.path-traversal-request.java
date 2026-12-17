import java.io.File;
import java.io.FileInputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import javax.servlet.http.HttpServletRequest;
import org.springframework.web.bind.annotation.PathVariable;

class Files2 {
    static final String BASE = "/srv/files";

    byte[] get(HttpServletRequest request) throws Exception {
        String name = request.getParameter("file");
        // ruleid: java.path-traversal-request
        FileInputStream in = new FileInputStream(new File(BASE, name));
        // ok: java.path-traversal-request
        Path safe = Paths.get(BASE).resolve(Paths.get("index.html"));
        in.close();
        return Files.readAllBytes(safe);
    }

    byte[] byId(@PathVariable String id) throws Exception {
        // ruleid: java.path-traversal-request
        return Files.readAllBytes(Paths.get(BASE, id));
    }

    byte[] byName(@PathVariable String id) throws Exception {
        // ok: java.path-traversal-request
        return Files.readAllBytes(Paths.get(BASE, Paths.get(id).getFileName().toString()));
    }

    byte[] checked(HttpServletRequest request) throws Exception {
        Path base = Paths.get(BASE);
        // ok: java.path-traversal-request
        Path target = base.resolve(request.getParameter("file"));
        if (!target.normalize().startsWith(base)) {
            throw new SecurityException("outside the base directory");
        }
        // ok: java.path-traversal-request
        return new FileInputStream(target.toFile()).readAllBytes();
    }

    byte[] canonical(HttpServletRequest request) throws Exception {
        File base = new File(BASE);
        // ok: java.path-traversal-request
        File file = new File(base, request.getParameter("file"));
        if (file.getCanonicalPath().startsWith(base.getCanonicalPath() + File.separator)) {
            // ok: java.path-traversal-request
            return new FileInputStream(file).readAllBytes();
        }
        return null;
    }

    byte[] normalizedFirst(HttpServletRequest request) throws Exception {
        Path base = Paths.get(BASE).toRealPath();
        // ok: java.path-traversal-request
        Path target = Paths.get(BASE, request.getParameter("file")).normalize();
        if (!target.startsWith(base)) {
            return null;
        }
        // ok: java.path-traversal-request
        return new FileInputStream(target.toFile()).readAllBytes();
    }

    byte[] prefixOnly(HttpServletRequest request) throws Exception {
        String name = request.getParameter("file");
        if (!name.startsWith(BASE)) {
            return null;
        }
        // ruleid: java.path-traversal-request
        return new FileInputStream(name).readAllBytes();
    }

    byte[] notNormalized(HttpServletRequest request) throws Exception {
        Path base = Paths.get(BASE);
        // ruleid: java.path-traversal-request
        Path target = base.resolve(request.getParameter("file"));
        if (!target.startsWith(base)) {
            return null;
        }
        // ruleid: java.path-traversal-request
        return new FileInputStream(target.toFile()).readAllBytes();
    }

    byte[] wrongBranch(HttpServletRequest request) throws Exception {
        Path base = Paths.get(BASE);
        Path target = base.resolve(request.getParameter("file"));
        if (target.normalize().startsWith(base)) {
            return null;
        } else {
            // ruleid: java.path-traversal-request
            return new FileInputStream(target.toFile()).readAllBytes();
        }
    }

    Object lookup(HttpServletRequest request, Resolver resolver) {
        // ok: java.path-traversal-request
        return resolver.resolve(request.getParameter("id"));
    }

    interface Resolver {
        Object resolve(String id);
    }
}
