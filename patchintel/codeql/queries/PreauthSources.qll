/** Reads patch-intel's generated pre-auth entrypoint list (file:function) as CodeQL sources. */
import python

/** Holds if `f` is an entrypoint patch-intel classified PRE-AUTH (from preauth-sources.yml). */
predicate isPreauthEntrypoint(Function f) {
  exists(string file, string name |
    preauthSourceRow(file, name) and
    f.getName() = name and
    f.getLocation().getFile().getRelativePath() = file
  )
}

/** Data-extension predicate populated by preauth-sources.yml (generated per-scan). */
extensible predicate preauthSourceRow(string file, string name);
