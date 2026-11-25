/**
 * @name Command injection reachable from a patch-intel pre-auth entrypoint
 * @description Flow from a function patch-intel marked PRE-AUTH to an os-command sink.
 * @kind path-problem
 * @problem.severity error
 * @id patchintel/preauth-command-injection
 * @tags security external/cwe/cwe-078
 */
import python
import semmle.python.dataflow.new.DataFlow
import semmle.python.dataflow.new.TaintTracking
import semmle.python.Concepts
import PreauthSources

module Cfg implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) {
    // seed: parameters of functions patch-intel flagged pre-auth (preauth-sources.yml)
    exists(Function f | isPreauthEntrypoint(f) and n.(DataFlow::ParameterNode).getScope() = f)
  }
  predicate isSink(DataFlow::Node n) { n = any(SystemCommandExecution e).getCommand() }
}
module Flow = TaintTracking::Global<Cfg>;
import Flow::PathGraph
from Flow::PathNode src, Flow::PathNode sink
where Flow::flowPath(src, sink)
select sink.getNode(), src, sink, "Command injection from a pre-auth entrypoint."
