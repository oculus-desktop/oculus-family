/* A GLib fixture: a test registered with these as its setup and teardown gets a folder of its
 * own, removed once it has passed. */

public string scratch;

void scratch_up () {
    try {
        scratch = DirUtils.make_tmp ("family-test-XXXXXX");
    } catch (FileError e) {
        error ("%s", e.message);
    }
}

void remove_tree (string path) {
    if (!FileUtils.test (path, FileTest.IS_SYMLINK) && FileUtils.test (path, FileTest.IS_DIR)) {
        try {
            var dir = Dir.open (path);
            unowned string? name;
            while ((name = dir.read_name ()) != null) {
                remove_tree (Path.build_filename (path, name));
            }
        } catch (FileError e) {
            warning ("%s", e.message);
        }
        DirUtils.remove (path);
    } else {
        FileUtils.unlink (path);
    }
}

void scratch_down () {
    remove_tree (scratch);
}
