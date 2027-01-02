import { ApprovalRequest } from "./ApprovalRequest";
import { Drills } from "./Drills";
import { formatTime } from "./format";
import { Caller, DrillLabel, OutcomeLabel } from "./labels";
import { isOpen } from "./queue";
import { ServerText } from "./ServerText";
import { endTime, PENDING_LIMIT, type ApprovalsState } from "./useApprovals";

const RECENT_SHOWN = 8;

export function Approvals(props: ApprovalsState) {
  const { entries, recent, now, waiting, updatedAt, decide, clearFinished } = props;
  const clearable = entries.filter((entry) => entry.sending === null && !isOpen(entry, now)).length;
  const settled = new Map(recent?.map((item) => [item.id, item.status]));

  return (
    <div className="approvals">
      <section aria-labelledby="waiting-heading">
        <div className="heading-row">
          <h1 id="waiting-heading">Waiting for you</h1>
          {clearable > 0 && (
            <button type="button" onClick={clearFinished}>
              Clear {clearable} finished
            </button>
          )}
        </div>
        {updatedAt === null ? (
          <p className="empty">{props.problem === null ? "Loading requests." : "No requests loaded yet."}</p>
        ) : (
          entries.length === 0 && (
            <div className="empty">
              <p>Nothing is waiting.</p>
              <p className="muted">
                When an agent calls a tool that needs approval, the call is held and appears here for
                you to approve or deny.
              </p>
            </div>
          )
        )}
        <ol className="requests">
          {entries.map((entry) => (
            <ApprovalRequest
              key={entry.approval.id}
              entry={entry}
              now={now}
              settledAs={settled.get(entry.approval.id)}
              onDecide={decide}
            />
          ))}
        </ol>
        {waiting >= PENDING_LIMIT && (
          <p className="muted">
            Only the oldest {PENDING_LIMIT} requests are shown. More may be waiting.
          </p>
        )}
      </section>

      <div className="side">
        <Drills score={props.drillScore} last={props.lastDrill} />
        <section aria-labelledby="recent-heading" className="recent">
          <h2 id="recent-heading">Recent decisions</h2>
          {props.recentProblem !== null && <p className="muted">Could not refresh this list.</p>}
          {recent === null ? (
            props.recentProblem === null && <p className="muted">Loading.</p>
          ) : recent.length === 0 ? (
            <p className="muted">No decisions yet.</p>
          ) : (
            <ol>
              {recent.slice(0, RECENT_SHOWN).map((item) => (
                <li key={item.id}>
                  <span className="tool">
                    <ServerText text={item.tool} />
                  </span>
                  {item.drill ? (
                    <DrillLabel drill={item.drill} />
                  ) : (
                    <OutcomeLabel status={item.status} />
                  )}
                  <span className="muted">
                    {item.status === "withdrawn" && "Requested "}
                    {item.decided_by !== null && (
                      <>
                        By <ServerText text={item.decided_by} />,{" "}
                      </>
                    )}
                    <time dateTime={endTime(item)}>{formatTime(endTime(item))}</time>,{" "}
                    <Caller agent={item.agent} session={item.session} />
                  </span>
                </li>
              ))}
            </ol>
          )}
        </section>
      </div>
    </div>
  );
}
