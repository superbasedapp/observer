package app.superbased.sdk;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.SecureRandom;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

/**
 * The policy pull's version-replay floor on disk (finding L1c; contract
 * docs/plans/ai-apps-seam-build-contract-2026-12-02.md 2.2 step 5): the last
 * accepted version and content digest per organization and subject, so a
 * restarted app cannot be served an older signed version than one it already
 * accepted. The file sits next to the SDK-held credential file
 * ({@code <credential file>.policy-floor}), is owner-only like it, and is
 * shared by every SDK (the same JSON):
 * {@code {"floors":{"<org_id>|<subject>":{"version":7,"digest":"<hex>"}}}}.
 * A missing, unreadable or corrupt file is no floor; a write never lowers a
 * floor already on disk.
 */
final class PolicyFloor {
  private PolicyFloor() {}

  static final String SUFFIX = ".policy-floor";
  private static final int LIMIT = 64 * 1024;
  private static final SecureRandom RANDOM = new SecureRandom();

  /** Where the floor for the credential file at credentialPath lives ("" for none). */
  static String path(String credentialPath) {
    return credentialPath == null || credentialPath.isEmpty() ? "" : credentialPath + SUFFIX;
  }

  /** The key that names a subject's floor within an organization. */
  static String key(String orgId, String subject) {
    return orgId + "|" + subject;
  }

  @SuppressWarnings("unchecked")
  private static Map<String, Seam.Last> readAll(String path) {
    Map<String, Seam.Last> out = new LinkedHashMap<>();
    if (path == null || path.isEmpty()) {
      return out;
    }
    try {
      Path p = Path.of(path);
      if (!Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS) || Files.size(p) > LIMIT) {
        return out;
      }
      Object doc = Json.parse(new String(Files.readAllBytes(p), StandardCharsets.UTF_8));
      if (!(doc instanceof Map) || !(((Map<String, Object>) doc).get("floors") instanceof Map)) {
        return out;
      }
      for (Map.Entry<String, Object> e : ((Map<String, Object>) ((Map<String, Object>) doc).get("floors")).entrySet()) {
        if (!(e.getValue() instanceof Map)) {
          continue;
        }
        Map<String, Object> f = (Map<String, Object>) e.getValue();
        if (f.get("version") instanceof Number && f.get("digest") instanceof String) {
          out.put(e.getKey(), new Seam.Last(((Number) f.get("version")).longValue(), (String) f.get("digest")));
        }
      }
    } catch (IOException | RuntimeException e) {
      return new LinkedHashMap<>();
    }
    return out;
  }

  /** The floor held for key, null when none. */
  static Seam.Last read(String path, String key) {
    Seam.Last f = readAll(path).get(key);
    return f != null && f.version > 0 ? f : null;
  }

  /**
   * Record key's floor: merged with the file's other keys, never lowering a
   * higher floor already there, written to an owner-only temporary file and
   * moved over the old one.
   */
  static void write(String path, String key, Seam.Last floor) throws IOException {
    if (path == null || path.isEmpty()) {
      return;
    }
    Map<String, Seam.Last> floors = readAll(path);
    Seam.Last have = floors.get(key);
    if (have != null && have.version > floor.version) {
      return;
    }
    floors.put(key, floor);
    Map<String, Object> doc = new LinkedHashMap<>();
    Map<String, Object> all = new LinkedHashMap<>();
    for (Map.Entry<String, Seam.Last> e : floors.entrySet()) {
      Map<String, Object> f = new LinkedHashMap<>();
      f.put("version", e.getValue().version);
      f.put("digest", e.getValue().digest);
      all.put(e.getKey(), f);
    }
    doc.put("floors", all);
    byte[] raw = Json.write(doc).getBytes(StandardCharsets.UTF_8);
    Path p = Path.of(path);
    Path dir = p.toAbsolutePath().getParent();
    boolean posix = dir != null && dir.getFileSystem().supportedFileAttributeViews().contains("posix");
    if (dir != null && !Files.isDirectory(dir)) {
      if (posix) {
        Files.createDirectories(dir, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
      } else {
        Files.createDirectories(dir);
      }
    }
    byte[] suffix = new byte[6];
    RANDOM.nextBytes(suffix);
    Path tmp = Path.of(path + ".tmp-" + Util.hex(suffix));
    try {
      if (posix) {
        Files.createFile(tmp, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
      } else {
        Files.createFile(tmp);
      }
      Files.write(tmp, raw, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING, StandardOpenOption.SYNC);
      Files.move(tmp, p, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
    } catch (FileAlreadyExistsException e) {
      throw e;
    } catch (IOException | RuntimeException e) {
      Files.deleteIfExists(tmp);
      throw e;
    }
  }

  /** The owner-only permissions the file is written with (for tests). */
  static Set<java.nio.file.attribute.PosixFilePermission> ownerOnly() {
    return PosixFilePermissions.fromString("rw-------");
  }
}
