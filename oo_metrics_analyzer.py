"""Chidamber & Kemerer (CK) + Mark Lorenz OO Metrics Analyzer for META.PORTAL.

Computes exact AST-based OO metrics aligned with Week #14 Lecture Slides (OO METRIC):
- WMC (Weighted Methods per Class = sum of McCabe Cyclomatic Complexity)
- CC per method (CC = number of simple conditions + 1)
- NMC (Number of Methods per Class)
- NIV (Number of Instance Variables)
- DIT (Depth of Inheritance Tree)
- NoC (Number of Children)
- RFC (Response For a Class = NMC + distinct invoked methods/functions)
- CBO (Coupling Between Objects)
- LCOM (Lack of Cohesion in Methods: P, Q, LCOM = max(0, P - Q))
- LOC, SLOC, Comment Lines, Avg Method LOC
- Warning Signs evaluation (Slide 39) & Mark Lorenz rules (Slide 34-35)
"""
from __future__ import annotations

import ast
import json
from itertools import combinations
from pathlib import Path


def count_simple_conditions(func_node: ast.AST) -> tuple[int, list[str]]:
    """Slide 41: CC = number of simple conditions + 1."""
    details: list[str] = []
    count = 0

    for node in ast.walk(func_node):
        if isinstance(node, ast.If):
            # Boolean ops inside test add extra simple conditions
            count += 1
            details.append(f"L{node.lineno}: if/elif")
        elif isinstance(node, ast.IfExp):
            count += 1
            details.append(f"L{node.lineno}: ternary-if")
        elif isinstance(node, (ast.For, ast.AsyncFor)):
            count += 1
            details.append(f"L{node.lineno}: for-loop")
        elif isinstance(node, ast.While):
            count += 1
            details.append(f"L{node.lineno}: while-loop")
        elif isinstance(node, ast.ExceptHandler):
            count += 1
            details.append(f"L{node.lineno}: except")
        elif isinstance(node, ast.comprehension):
            count += 1 + len(node.ifs)
            details.append(f"comprehension (+{1 + len(node.ifs)})")
        elif isinstance(node, ast.BoolOp):
            # An `a and b and c` has 2 additional simple conditions beyond the enclosing branch,
            # or if standalone expression (e.g. `return a and b` or `x = a or b`), adds len(values)-1
            extra = len(node.values) - 1
            count += extra
            op_name = "and" if isinstance(node.op, ast.And) else "or"
            details.append(f"L{node.lineno}: `{op_name}` (+{extra})")
    return count, details


def analyze_files(py_files: list[Path]) -> dict:
    classes: dict[str, dict] = {}
    all_class_names: set[str] = set()

    parsed_files: list[tuple[Path, str, ast.Module]] = []
    for p in py_files:
        src = p.read_text(encoding="utf-8")
        tree = ast.parse(src, filename=p.name)
        parsed_files.append((p, src, tree))
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef):
                all_class_names.add(node.name)

    # First pass: collect class definitions & bases
    base_map: dict[str, list[str]] = {}
    for p, src, tree in parsed_files:
        lines = src.splitlines()
        for node in tree.body:
            if isinstance(node, ast.ClassDef):
                bases = []
                for b in node.bases:
                    if isinstance(b, ast.Name):
                        bases.append(b.id)
                    elif isinstance(b, ast.Attribute):
                        bases.append(b.attr)
                base_map[node.name] = bases

                start = node.lineno
                end = getattr(node, "end_lineno", start)
                cls_lines = lines[start - 1:end]
                loc = len(cls_lines)
                sloc = sum(1 for ln in cls_lines if ln.strip() and not ln.strip().startswith("#"))
                comments = sum(1 for ln in cls_lines if ln.strip().startswith("#"))
                # Count docstrings as documentation/comment lines too
                if ast.get_docstring(node):
                    comments += len(ast.get_docstring(node).splitlines())

                methods = []
                inst_vars: set[str] = set()
                method_ivars: dict[str, set[str]] = {}
                called_funcs: set[str] = set()
                referenced_classes: set[str] = set()

                for bname in bases:
                    if bname in all_class_names and bname != node.name:
                        referenced_classes.add(bname)

                for item in node.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        m_start = item.lineno
                        m_end = getattr(item, "end_lineno", m_start)
                        m_lines = lines[m_start - 1:m_end]
                        m_sloc = sum(1 for ln in m_lines if ln.strip() and not ln.strip().startswith("#"))
                        if ast.get_docstring(item):
                            comments += len(ast.get_docstring(item).splitlines())
                        conds, cond_details = count_simple_conditions(item)
                        cc = conds + 1

                        ivars_used: set[str] = set()
                        m_calls: set[str] = set()
                        for sub in ast.walk(item):
                            # self.<attr>
                            if isinstance(sub, ast.Attribute) and isinstance(sub.value, ast.Name) and sub.value.id == "self":
                               # Distinguish method calls on self vs attribute access
                                ivars_used.add(sub.attr)
                            if isinstance(sub, ast.Call):
                                if isinstance(sub.func, ast.Name):
                                    m_calls.add(sub.func.id)
                                    if sub.func.id in all_class_names and sub.func.id != node.name:
                                        referenced_classes.add(sub.func.id)
                                elif isinstance(sub.func, ast.Attribute):
                                    m_calls.add(sub.func.attr)
                            if isinstance(sub, ast.Name) and sub.id in all_class_names and sub.id != node.name:
                                referenced_classes.add(sub.id)

                        # Remove own method names from ivars_used later
                        method_ivars[item.name] = ivars_used
                        called_funcs.update(m_calls)
                        methods.append({
                            "name": item.name,
                            "lineno": m_start,
                            "end_lineno": m_end,
                            "loc": len(m_lines),
                            "sloc": m_sloc,
                            "simple_conditions": conds,
                            "cc": cc,
                            "details": cond_details,
                        })

                method_names = {m["name"] for m in methods}
                if "_JsonStore" in bases:
                    method_names.update({"_load", "_locked", "_commit"})
                # Filter out method names from instance variables
                for mname in method_ivars:
                    method_ivars[mname] = {v for v in method_ivars[mname] if v not in method_names}
                    inst_vars.update(method_ivars[mname])
                if "_JsonStore" in bases:
                    inst_vars.update({"path", "data"})

                nmc = len(methods)
                wmc = sum(m["cc"] for m in methods)
                # RFC = |M U R| (local methods + distinct external methods/functions invoked)
                external_calls = called_funcs - method_names
                rfc = nmc + len(external_calls)

                # LCOM1 (Chidamber & Kemerer): pairs of non-static methods
                non_empty_methods = [m["name"] for m in methods]
                p_disjoint = 0
                q_shared = 0
                for m1, m2 in combinations(non_empty_methods, 2):
                    s1 = method_ivars.get(m1, set())
                    s2 = method_ivars.get(m2, set())
                    if not s1 and not s2:
                        continue
                    if s1 & s2:
                        q_shared += 1
                    else:
                        p_disjoint += 1
                lcom = max(0, p_disjoint - q_shared)

                avg_m_loc = round(sum(m["sloc"] for m in methods) / nmc, 2) if nmc else 0.0

                classes[node.name] = {
                    "class": node.name,
                    "file": p.name,
                    "bases": bases,
                    "loc": loc,
                    "sloc": sloc,
                    "comments": comments,
                    "nmc": nmc,
                    "wmc": wmc,
                    "avg_cc": round(wmc / nmc, 2) if nmc else 0.0,
                    "max_cc": max((m["cc"] for m in methods), default=0),
                    "niv": len(inst_vars),
                    "instance_vars": sorted(inst_vars),
                    "rfc": rfc,
                    "external_calls_count": len(external_calls),
                    "cbo_refs": referenced_classes,
                    "lcom": lcom,
                    "lcom_p": p_disjoint,
                    "lcom_q": q_shared,
                    "avg_method_sloc": avg_m_loc,
                    "methods": methods,
                }

    # Compute DIT, NoC, and symmetric CBO (A coupled to B if A uses B or B uses A)
    def get_dit(cname: str, visited: set[str] | None = None) -> int:
        visited = visited or set()
        if cname in visited:
            return 0
        visited.add(cname)
        bases = base_map.get(cname, [])
        if not bases:
            return 1  # inherits implicit `object`
        depths = []
        for b in bases:
            if b in classes:
                depths.append(1 + get_dit(b, set(visited)))
            elif b == "object":
                depths.append(1)
            else:
                depths.append(2)  # external base class (e.g. Exception -> BaseException -> object)
        return max(depths)

    for cname, info in classes.items():
        info["dit"] = get_dit(cname)
        info["noc"] = sum(1 for other, obases in base_map.items() if cname in obases and other != cname)

    # Symmetric CBO + check module couplings (e.g., app.py instantiating store classes)
    # Also check how many route functions in app.py couple to each class? Keep CBO strictly class-to-class OO coupling,
    # and separately report `app_route_usages`!
    app_src = ""
    for p, src, _ in parsed_files:
        if p.name == "app.py":
            app_src = src

    cbo_snapshot = {k: set(v["cbo_refs"]) for k, v in classes.items()}
    for cname, info in classes.items():
        coupled = set(cbo_snapshot[cname])
        for other_name, other_refs in cbo_snapshot.items():
            if other_name != cname and cname in other_refs:
                coupled.add(other_name)
        info["cbo"] = len(coupled)
        info["coupled_classes"] = sorted(coupled)
        del info["cbo_refs"]
        info["app_references"] = app_src.count(cname)

        # Slide 39 Warning Signs
        warnings = []
        if info["rfc"] > 100:
            warnings.append("RFC > 100")
        if info["nmc"] > 0 and info["rfc"] > 5 * info["nmc"]:
            warnings.append(f"RFC ({info['rfc']}) > 5*NMC ({5 * info['nmc']})")
        if info["cbo"] > 5:
            warnings.append("CBO > 5")
        if info["wmc"] > 100:
            warnings.append("WMC > 100")
        if info["nmc"] > 40:
            warnings.append("NMC > 40")
        info["warning_signs"] = warnings

    # Module-level summary
    file_summaries = []
    for p, src, tree in parsed_files:
        lines = src.splitlines()
        funcs = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
        func_ccs = [count_simple_conditions(fn)[0] + 1 for fn in funcs]
        file_summaries.append({
            "file": p.name,
            "loc": len(lines),
            "sloc": sum(1 for ln in lines if ln.strip() and not ln.strip().startswith("#")),
            "comments": sum(1 for ln in lines if ln.strip().startswith("#")),
            "functions_and_methods": len(funcs),
            "total_cc": sum(func_ccs),
            "avg_cc": round(sum(func_ccs) / len(funcs), 2) if funcs else 0.0,
            "max_cc": max(func_ccs, default=0),
        })

    return {
        "files": file_summaries,
        "classes": sorted(classes.values(), key=lambda x: x["wmc"], reverse=True),
    }


if __name__ == "__main__":
    root = Path(r"d:\A. Semester 5\Impal\Meta Portal - Live Web copy prototype")
    targets = [root / "web_models.py", root / "app.py", root / "portal_data.py", root / "create_admin.py"]
    res = analyze_files([p for p in targets if p.is_file()])
    out_path = Path(__file__).parent / "oo_metrics_result.json"
    out_path.write_text(json.dumps(res, indent=2, ensure_ascii=False), encoding="utf-8")
    print("Saved OO metrics to:", out_path)
    for c in res["classes"]:
        print(
            f"{c['class']:16s} | file={c['file']:13s} | NMC={c['nmc']:2d} | WMC={c['wmc']:2d} "
            f"| MaxCC={c['max_cc']:2d} | DIT={c['dit']} | NoC={c['noc']} | RFC={c['rfc']:2d} "
            f"| CBO={c['cbo']} | LCOM={c['lcom']:2d} | NIV={c['niv']} | warnings={c['warning_signs']}"
        )
