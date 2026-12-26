# What the namespaces of a project look like right now, for ready.sh.
# Input: the lists of deployments, statefulsets, daemonsets, pods, jobs and events, slurped.
#   waiting  workloads that do not have all their pods ready
#   facts    things that happened and do not un-happen: a pod exists, a container started or got ready, a job is done.
#            A new one is progress. A restart is not a fact, so a container that crashes in a loop makes no progress.
#   doomed   containers that cannot start as they are, with the reason in the words of Kubernetes
[.[].items[]?] as $all
| ($all | map(select(.kind == "Job" and any(.metadata.ownerReferences[]?; .kind == "CronJob")) | .metadata.name)) as $cron
| ($all | map(select(.kind == "Pod" and (any(.metadata.ownerReferences[]?; .kind == "Job" and (.name | IN($cron[]))) | not)))) as $pods
| def one_line: gsub("\\s+"; " ") | .[0:300];
  def short: "\(.metadata.namespace)/\(.metadata.name)";
  # A pod that waits for a volume says why only in its events.
  def mount: . as $p | [$all[] | select(.kind == "Event" and .reason == "FailedMount" and .involvedObject.name == $p.metadata.name
      and (.message | test("not found"))) | .message] | last // empty;
{
  waiting: [$all[]
    | (if .kind == "Deployment" or .kind == "StatefulSet" then {want: (.spec.replicas // 1), have: (.status.readyReplicas // 0)}
       elif .kind == "DaemonSet" then {want: (.status.desiredNumberScheduled // 0), have: (.status.numberReady // 0)}
       else empty end) as $n
    | select($n.have < $n.want or (.status.observedGeneration // 0) < (.metadata.generation // 0))
    | "\(.kind) \(short): \($n.have) of \($n.want) ready"],
  workloads: ([$all[] | select(.kind | IN("Deployment", "StatefulSet", "DaemonSet"))] | length),
  facts: ([$pods[]
      | short as $p
      | "pod \($p)",
        (.status.conditions[]? | select(.status == "True" and (.type | IN("PodScheduled", "Initialized"))) | "\(.type) \($p)"),
        (((.status.initContainerStatuses // []) + (.status.containerStatuses // []))[]
          | if .state.running or .state.terminated or .lastState.terminated then "started \($p) \(.name)" else empty end,
            if .ready then "ready \($p) \(.name)" else empty end)]
    + [$all[] | select(.kind == "Job" and (.metadata.name | IN($cron[]) | not) and (.status.succeeded // 0) > 0) | "done \(short)"]
    + [$all[] | select(.kind | IN("Deployment", "StatefulSet", "DaemonSet")) | "\(.kind) \(short) \(.status.readyReplicas // .status.numberReady // 0)"]
    | unique),
  doomed: ([$pods[]
      | select(.status.phase != "Succeeded")
      | . as $pod | short as $p
      | (((.status.initContainerStatuses // []) + (.status.containerStatuses // []))[]
          | (.state.waiting.reason // "") as $why | (.state.waiting.message // "") as $msg
          | if $why | IN("CreateContainerConfigError", "CreateContainerError", "InvalidImageName", "ErrImageNeverPull")
              then {pod: $p, container: .name, why: ("\($why): \($msg)" | one_line)}
            elif ($why | IN("ErrImagePull", "ImagePullBackOff")) and ($msg | test("not found|manifest unknown|unauthorized|denied|no such host"; "i"))
              then {pod: $p, container: .name, why: ("the image cannot be pulled: \($msg)" | one_line)}
            elif (.ready | not) and .restartCount >= 3
              then {pod: $p, container: .name, crashed: (.lastState.terminated.startedAt // .state.terminated.startedAt),
                    why: "it exits after every start, \(.restartCount) restarts, exit code \(.lastState.terminated.exitCode // .state.terminated.exitCode // "?")"}
            else empty end),
        (.status.conditions[]? | select(.type == "PodScheduled" and .status == "False" and .reason == "Unschedulable")
          | {pod: $p, why: ("no node takes the pod: \(.message)" | one_line)}),
        (select(.status.phase == "Pending" and all((.status.containerStatuses // [])[]; .state.waiting != null)) | mount
          | {pod: $p, why: one_line})]
    + [$all[] | select(.kind | IN("Deployment", "StatefulSet", "DaemonSet"))
        | . as $w | .status.conditions[]? | select(.type == "ReplicaFailure" and .status == "True")
        | {pod: ($w | "\(.kind) \(short)"), why: ("its pods are refused: \(.message)" | one_line)}]
    | unique)
}
