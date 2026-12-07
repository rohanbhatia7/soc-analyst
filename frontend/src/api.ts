export type User = { id: string; email: string };
export type Session = { user: User; ai_model: string | null };
export type Investigation = {
  id: string;
  original_filename: string;
  file_size_bytes: number;
  status: "processing" | "completed" | "failed";
  ai_status: "pending" | "completed" | "unavailable" | "failed";
  created_at: string;
  finished_at: string | null;
  results_ready: boolean;
  event_count: number;
  finding_count: number;
};
export type Detail = Investigation & {
  processing_error: string | null;
  ai_error: string | null;
  ai_model: string | null;
  summary: string | null;
  rejected_line_count: number;
  parse_errors: { line_number: number; message: string }[];
  first_event_at: string | null;
  last_event_at: string | null;
  distinct_source_ips: number;
  flagged_event_count: number;
};
export type FindingRef = {
  id: string;
  title: string;
  source: "rule" | "ai";
  severity: "low" | "medium" | "high" | "critical";
  confidence: number;
};
export type Finding = FindingRef & {
  explanation: string;
  first_event_at: string;
  last_event_at: string;
  evidence_count: number;
};
export type LogEvent = {
  id: string;
  line_number: number;
  occurred_at: string;
  source_ip: string;
  method: string | null;
  request_target: string | null;
  status_code: number;
  response_bytes: number | null;
  user_agent: string | null;
  raw_line: string;
  findings: FindingRef[];
};
export type TimelineBucket = {
  start: string;
  end: string;
  event_count: number;
  flagged_event_count: number;
};
export type TimelineData = {
  bucket_seconds: number;
  buckets: TimelineBucket[];
};
export type Page<T> = {
  items: T[];
  total: number;
  page: number;
  page_size: number;
};
export class ApiError extends Error {
  constructor(
    message: string,
    public status: number,
  ) {
    super(message);
  }
}
export async function api<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch("/api" + path, {
    credentials: "same-origin",
    ...init,
  });
  if (!response.ok) {
    const body = await response.json().catch(() => null);
    const detail = body?.detail;
    const message =
      typeof detail === "string"
        ? detail
        : Array.isArray(detail)
          ? detail.map((e: { msg: string }) => e.msg).join("; ")
          : "Request failed. Please try again.";
    throw new ApiError(message, response.status);
  }
  return response.status === 204 ? (undefined as T) : response.json();
}
