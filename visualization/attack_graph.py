import networkx as nx
import matplotlib.pyplot as plt
from typing import Iterable, Tuple, List, Dict, Any
import json
from pathlib import Path


def build_attack_graph(edges: Iterable[Tuple[str, str]]) -> nx.DiGraph:
    G = nx.DiGraph()
    G.add_edges_from(edges)
    return G


def show_attack_graph(graph: nx.DiGraph) -> None:
    pos = nx.spring_layout(graph)
    nx.draw(graph, pos, with_labels=True, node_color="#f7c948", edge_color="#333333")
    plt.title("Rec0nx Attack Path")
    plt.show()


def export_graph_json(edges: List[Tuple[str, str]], path: str) -> None:
    """Export edges to Cytoscape/JS-friendly JSON."""
    nodes = set()
    for s, t in edges:
        nodes.add(s); nodes.add(t)
    data: Dict[str, List[Dict[str, Any]]] = {
        "nodes": [{"data": {"id": n, "label": n}} for n in nodes],
        "edges": [{"data": {"source": s, "target": t, "label": "link"}} for s, t in edges],
    }
    Path(path).write_text(json.dumps(data, indent=2), encoding="utf-8")
