# One pass over a byte range of the raw LANL auth file (6 Dec 2026, after the external review).
# 1. exact times of the logins between computers in the flagged user-hours (first and last second, count, failures,
#    first successful second; the last was added in a second pass on 6 Dec 2026 with the same rule)
# 2. which users log in from each computer in the computer-hours whose DNS and flow activity is shared out to users
BEGIN { FS = "," }
FILENAME == ARGV[1] { F[$1 SUBSEP $2] = 1; next }
FILENAME == ARGV[2] { H[$1 SUBSEP $2] = 1; next }
{
  t = $1 + 0; w = int(t / 3600); u = $2; sub(/@.*/, "", u); s = $4; d = $5
  if (((u SUBSEP w) in F) && s != d) {
    k = u SUBSEP w SUBSEP s SUBSEP d
    if (!(k in M) || t < M[k]) M[k] = t
    if (t > X[k]) X[k] = t
    N[k]++
    if ($9 != "Success") Z[k]++
    else if (!(k in OK) || t < OK[k]) OK[k] = t
  }
  if ((s SUBSEP w) in H) U[s SUBSEP w SUBSEP u] = 1
}
END {
  for (k in M) { split(k, a, SUBSEP); print a[1] "," a[2] "," a[3] "," a[4] "," M[k] "," X[k] "," N[k] "," (Z[k] + 0) "," ((k in OK) ? OK[k] : "") > OUT1 }
  for (k in U) { split(k, a, SUBSEP); print a[1] "," a[2] "," a[3] > OUT2 }
}
