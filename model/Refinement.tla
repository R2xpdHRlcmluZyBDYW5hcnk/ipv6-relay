--------------------------- MODULE Refinement ----------------------------
EXTENDS Daemon, Json

Export(before, event, after) == PrintT(ToJson(<<before, event, after>>))
==========================================================================
