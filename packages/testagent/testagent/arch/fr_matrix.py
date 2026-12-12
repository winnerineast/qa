"""Axiomatic Design FR-DP lower-triangular design matrix builder and renderers."""

from __future__ import annotations

from collections import deque
import heapq
import html
from typing import Any, Literal, Sequence

from testagent.contracts import (
    ArchConfig,
    ArchFrCell,
    ArchFrMatrix,
    ArchModuleNode,
)
from testagent.privacy.classify import match_glob


def tarjan_sccs(
    nodes: Sequence[str],
    adj: dict[str, set[str]],
    *,
    min_size: int = 2,
) -> list[list[str]]:
    """Compute strongly connected components via Tarjan's algorithm."""
    index_counter = 0
    indices: dict[str, int] = {}
    lowlink: dict[str, int] = {}
    on_stack: set[str] = set()
    stack: list[str] = []
    sccs: list[list[str]] = []

    def strongconnect(v: str) -> None:
        nonlocal index_counter
        indices[v] = index_counter
        lowlink[v] = index_counter
        index_counter += 1
        stack.append(v)
        on_stack.add(v)
        for w in sorted(adj.get(v, ())):
            if w not in indices:
                strongconnect(w)
                lowlink[v] = min(lowlink[v], lowlink[w])
            elif w in on_stack:
                lowlink[v] = min(lowlink[v], indices[w])
        if lowlink[v] == indices[v]:
            comp: list[str] = []
            while True:
                w = stack.pop()
                on_stack.remove(w)
                comp.append(w)
                if w == v:
                    break
            if len(comp) >= min_size:
                sccs.append(sorted(comp))

    for v in sorted(nodes):
        if v not in indices:
            strongconnect(v)
    return sorted(sccs, key=lambda c: (len(c), c[0]))


def _shortest_module_path(
    start_mods: Sequence[str],
    target_mods: set[str],
    import_adj: dict[str, set[str]],
    *,
    max_depth: int | None,
) -> list[str]:
    if not start_mods or not target_mods:
        return []
    queue: deque[tuple[str, list[str]]] = deque()
    visited: set[str] = set()
    for src in start_mods:
        visited.add(src)
        queue.append((src, [src]))

    while queue:
        cur, path = queue.popleft()
        depth = len(path) - 1
        if max_depth is not None and depth >= max_depth:
            continue
        for nxt in sorted(import_adj.get(cur, ())):
            if nxt in target_mods:
                return [*path, nxt]
            if nxt not in visited:
                visited.add(nxt)
                queue.append((nxt, [*path, nxt]))
    return []


def topological_fr_order(
    declared_order: list[str],
    dep_adj: dict[str, set[str]],
) -> tuple[list[str], list[list[str]]]:
    """Order FRs so foundations precede dependents (`j` before `i` when FR_i uses DP_j)."""
    decl_idx = {fid: idx for idx, fid in enumerate(declared_order)}
    all_sccs = tarjan_sccs(declared_order, dep_adj, min_size=1)
    coupled_groups = [
        sorted(comp, key=lambda fid: decl_idx[fid])
        for comp in all_sccs
        if len(comp) >= 2
    ]
    coupled_groups.sort(key=lambda comp: decl_idx[comp[0]])

    comp_of: dict[str, int] = {}
    ordered_comps: list[list[str]] = []
    for cid, comp in enumerate(all_sccs):
        comp_sorted = sorted(comp, key=lambda fid: decl_idx[fid])
        ordered_comps.append(comp_sorted)
        for fid in comp_sorted:
            comp_of[fid] = cid

    # Orientation: if FR_i depends on DP_j, prerequisite comp(j) must precede comp(i)
    prereq_out: dict[int, set[int]] = {cid: set() for cid in range(len(ordered_comps))}
    indeg: dict[int, int] = {cid: 0 for cid in range(len(ordered_comps))}
    for src_fr, targets in dep_adj.items():
        cs = comp_of[src_fr]
        for dst_dp in targets:
            cd = comp_of[dst_dp]
            if cs != cd and cs not in prereq_out[cd]:
                prereq_out[cd].add(cs)
                indeg[cs] += 1

    heap: list[tuple[int, int]] = [
        (decl_idx[ordered_comps[cid][0]], cid)
        for cid, deg in indeg.items()
        if deg == 0
    ]
    heapq.heapify(heap)

    reordered: list[str] = []
    while heap:
        _, cid = heapq.heappop(heap)
        reordered.extend(ordered_comps[cid])
        for dep_cid in sorted(prereq_out[cid]):
            indeg[dep_cid] -= 1
            if indeg[dep_cid] == 0:
                heapq.heappush(heap, (decl_idx[ordered_comps[dep_cid][0]], dep_cid))

    return reordered, coupled_groups


def build_fr_design_matrix(
    modules: Sequence[ArchModuleNode],
    import_adj: dict[str, set[str]],
    co_change_pairs: Sequence[tuple[str, str]],
    config: ArchConfig,
) -> ArchFrMatrix | None:
    """Evaluate Axiomatic Design FR-DP independence and lower-triangularity."""
    if not config.functional_requirements:
        return None

    declared_order = [fr.id for fr in config.functional_requirements]
    fr_names = {fr.id: fr.name for fr in config.functional_requirements}
    module_ids = sorted(m.id for m in modules)

    dp_modules: dict[str, list[str]] = {}
    unmapped_frs: list[str] = []
    for fr in config.functional_requirements:
        matched = sorted(mid for mid in module_ids if any(match_glob(mid, g) for g in fr.dp_globs))
        dp_modules[fr.id] = matched
        if not matched:
            unmapped_frs.append(fr.id)

    co_change_set: set[tuple[str, str]] = set()
    for a, b in co_change_pairs:
        co_change_set.add((a, b))
        co_change_set.add((b, a))

    raw_cells: list[tuple[str, str, Literal["self", "import", "transitive", "overlap", "co_change"], list[str]]] = []
    dep_adj: dict[str, set[str]] = {fid: set() for fid in declared_order}
    max_depth = None if config.fr_transitive else 1

    for row_fr in declared_order:
        row_mods = dp_modules[row_fr]
        row_set = set(row_mods)
        raw_cells.append((row_fr, row_fr, "self", []))
        for col_dp in declared_order:
            if row_fr == col_dp:
                continue
            col_mods = dp_modules[col_dp]
            col_set = set(col_mods)
            overlap = sorted(row_set & col_set)
            if overlap:
                raw_cells.append((row_fr, col_dp, "overlap", [overlap[0]]))
                dep_adj[row_fr].add(col_dp)
                continue

            witness = _shortest_module_path(row_mods, col_set, import_adj, max_depth=max_depth)
            if witness:
                rel: Literal["import", "transitive"] = "import" if len(witness) == 2 else "transitive"
                raw_cells.append((row_fr, col_dp, rel, witness))
                dep_adj[row_fr].add(col_dp)
                continue

            if config.fr_include_co_change and row_mods and col_mods:
                pair_hit: tuple[str, str] | None = None
                for rm in row_mods:
                    for cm in col_mods:
                        if (rm, cm) in co_change_set:
                            pair_hit = (rm, cm)
                            break
                    if pair_hit is not None:
                        break
                if pair_hit is not None:
                    raw_cells.append((row_fr, col_dp, "co_change", [pair_hit[0], pair_hit[1]]))
                    dep_adj[row_fr].add(col_dp)

    reordered_order, coupled_groups = topological_fr_order(declared_order, dep_adj)
    decl_idx = {fid: idx for idx, fid in enumerate(declared_order)}
    reord_idx = {fid: idx for idx, fid in enumerate(reordered_order)}

    cells: list[ArchFrCell] = []
    declared_upper = 0
    reordered_upper = 0
    for row_fr, col_dp, rel_kind, witness in raw_cells:
        in_decl_upper = decl_idx[col_dp] > decl_idx[row_fr]
        in_reord_upper = reord_idx[col_dp] > reord_idx[row_fr]
        if in_decl_upper:
            declared_upper += 1
        if in_reord_upper:
            reordered_upper += 1
        cells.append(
            ArchFrCell(
                row_fr=row_fr,
                col_dp=col_dp,
                relation=rel_kind,
                in_declared_upper_triangle=in_decl_upper,
                in_upper_triangle=in_reord_upper,
                witness_path=witness,
            )
        )

    off_diag_count = sum(1 for c in cells if c.relation != "self")
    if coupled_groups:
        status: Literal["uncoupled", "decoupled", "coupled"] = "coupled"
    elif off_diag_count == 0:
        status = "uncoupled"
    else:
        status = "decoupled"

    break_candidates = [c for c in cells if c.in_upper_triangle]
    break_candidates.sort(key=lambda c: (len(c.witness_path), decl_idx[c.row_fr], decl_idx[c.col_dp]))
    suggested_break_edges = [
        {
            "row_fr": c.row_fr,
            "col_dp": c.col_dp,
            "relation": c.relation,
            "witness_path": list(c.witness_path),
        }
        for c in break_candidates[:10]
    ]

    return ArchFrMatrix(
        status=status,
        declared_order=declared_order,
        reordered_order=reordered_order,
        fr_names=fr_names,
        dp_modules=dp_modules,
        unmapped_frs=unmapped_frs,
        cells=cells,
        coupled_groups=coupled_groups,
        declared_upper_violations=declared_upper,
        reordered_upper_violations=reordered_upper,
        suggested_break_edges=suggested_break_edges,
    )


def _cell_lookup(matrix: ArchFrMatrix) -> dict[tuple[str, str], ArchFrCell]:
    return {(c.row_fr, c.col_dp): c for c in matrix.cells}


def _cell_marker(cell: ArchFrCell | None, *, reordered: bool) -> str:
    if cell is None:
        return "."
    if cell.relation == "self":
        return "X"
    in_upper = cell.in_upper_triangle if reordered else cell.in_declared_upper_triangle
    if in_upper:
        return "!"
    return "x"


def render_fr_matrix_ascii(matrix: ArchFrMatrix, *, reordered: bool = True) -> str:
    """Render an ASCII FR x DP design matrix showing [X] diag, [x] lower, [!] upper violation."""
    order = matrix.reordered_order if reordered else matrix.declared_order
    if not order:
        return "(no functional requirements configured)"
    lookup = _cell_lookup(matrix)
    col_w = max(4, *(len(fid) for fid in order))
    label_w = max(12, *(len(f"{fid} ({matrix.fr_names.get(fid, fid)})") for fid in order))

    header_cols = " ".join(fid.center(col_w) for fid in order)
    lines = [
        f"FR-DP Matrix status={matrix.status} | declared_upper={matrix.declared_upper_violations} | reordered_upper={matrix.reordered_upper_violations}",
        f"{'FR \\ DP'.ljust(label_w)} | {header_cols}",
        f"{'-' * label_w}-+-{'-' * len(header_cols)}",
    ]
    for r in order:
        row_lbl = f"{r} ({matrix.fr_names.get(r, r)})".ljust(label_w)
        row_cells: list[str] = []
        for c in order:
            mark = _cell_marker(lookup.get((r, c)), reordered=reordered)
            tok = f"[{mark}]" if mark != "." else "."
            row_cells.append(tok.center(col_w))
        lines.append(f"{row_lbl} | {' '.join(row_cells)}")
    lines.append("Legend: [X]=own DP  [x]=lower-triangle dependency  [!]=upper-triangle violation  .=independent")
    return "\n".join(lines)


def render_fr_matrix_markdown(matrix: ArchFrMatrix, *, reordered: bool = True) -> str:
    """Render a Markdown FR x DP matrix table with coupling summary."""
    order = matrix.reordered_order if reordered else matrix.declared_order
    if not order:
        return "_No functional requirements configured._"
    lookup = _cell_lookup(matrix)
    lines = [
        (
            f"- **Matrix Status**: `{matrix.status}` | **Order**: `{', '.join(order)}` | "
            f"**Upper-Triangle Violations**: `declared={matrix.declared_upper_violations}`, "
            f"`reordered={matrix.reordered_upper_violations}`"
        ),
        "",
        "| FR \\ DP | " + " | ".join(f"`DP({fid})`" for fid in order) + " |",
        "|---|" + "|".join(":---:" for _ in order) + "|",
    ]
    for r in order:
        marks: list[str] = []
        for c in order:
            cell = lookup.get((r, c))
            mark = _cell_marker(cell, reordered=reordered)
            marks.append(f"**`{mark}`**" if mark in {"X", "!"} else f"`{mark}`")
        lines.append(f"| `{r}` ({matrix.fr_names.get(r, r)}) | " + " | ".join(marks) + " |")
    if matrix.suggested_break_edges:
        lines.append("")
        lines.append("Suggested dependencies to invert/break for lower-triangularity:")
        for edge in matrix.suggested_break_edges[:5]:
            wpath = " -> ".join(edge.get("witness_path") or [])
            lines.append(f"- `{edge['row_fr']} -> {edge['col_dp']}` (`{edge['relation']}`): `{wpath}`")
    return "\n".join(lines)


def render_fr_matrix_html(matrix: ArchFrMatrix, *, reordered: bool = True) -> str:
    """Render an XSS-escaped HTML FR x DP matrix table for standalone reports."""
    order = matrix.reordered_order if reordered else matrix.declared_order
    if not order:
        return ""
    lookup = _cell_lookup(matrix)
    head_cells = "".join(f"<th><code>DP({html.escape(fid, quote=True)})</code></th>" for fid in order)
    rows_html: list[str] = []
    for r in order:
        tds: list[str] = []
        for c in order:
            cell = lookup.get((r, c))
            mark = _cell_marker(cell, reordered=reordered)
            css = "fr-empty"
            title_attr = ""
            if mark == "X":
                css = "fr-self"
            elif mark == "!":
                css = "fr-upper"
            elif mark == "x":
                css = "fr-lower"
            if cell is not None and cell.witness_path:
                wtxt = f"{cell.relation}: {' -> '.join(cell.witness_path)}"
                title_attr = f" title='{html.escape(wtxt, quote=True)}'"
            tds.append(f"<td class='{css}'{title_attr}><code>{mark}</code></td>")
        lbl = f"<code>{html.escape(r, quote=True)}</code> {html.escape(matrix.fr_names.get(r, r), quote=True)}"
        rows_html.append(f"<tr><th>{lbl}</th>{''.join(tds)}</tr>")

    coupled_html = ""
    if matrix.coupled_groups:
        grp_s = "; ".join(", ".join(g) for g in matrix.coupled_groups)
        coupled_html = f"<p class='detail'>Coupled FR groups: <code>{html.escape(grp_s, quote=True)}</code></p>"

    return (
        "<div class='fr-section'>"
        "<h3>FR-DP Axiomatic Design Matrix</h3>"
        f"<p>Status: <strong>{html.escape(matrix.status, quote=True)}</strong> | "
        f"Upper-triangle violations: declared=<strong>{matrix.declared_upper_violations}</strong>, "
        f"reordered=<strong>{matrix.reordered_upper_violations}</strong></p>"
        f"{coupled_html}"
        "<table class='fr-matrix'>"
        f"<thead><tr><th>FR \\ DP</th>{head_cells}</tr></thead>"
        f"<tbody>{''.join(rows_html)}</tbody>"
        "</table>"
        "</div>"
    )
