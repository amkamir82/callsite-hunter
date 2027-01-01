// Export the functions that call any of the given callees, in callsite-hunter's graph schema
// (see callsite_hunter/graph.py). Run: joern --script joern_export.sc --param cpgFile=...
//   --param outFile=... --param callees=name1,name2
import io.shiftleft.semanticcpg.language.*
import io.shiftleft.codepropertygraph.generated.EdgeTypes
import io.shiftleft.codepropertygraph.generated.nodes.*
import java.io.PrintWriter

def esc(s: String): String = {
  val b = new StringBuilder("\"")
  s.foreach {
    case '"' => b.append("\\\"")
    case '\\' => b.append("\\\\")
    case '\n' => b.append("\\n")
    case '\r' => b.append("\\r")
    case '\t' => b.append("\\t")
    case c if c < ' ' => b.append(f"\\u${c.toInt}%04x")
    case c => b.append(c)
  }
  b.append("\"").toString
}

// A call through a pointer, `(*cinfo->mem->alloc_sarray)(...)`, is named after the member it is
// stored in (alloc_sarray), as stage 2 names it; Joern calls them all <operator>.pointerCall.
val Member = """(?s).*?(\w+)\W*$""".r
def pointerName(c: Call): Option[String] = c.receiver.code.headOption.collect { case Member(n) => n }
def callName(c: Call): String =
  if (c.name == "<operator>.pointerCall") pointerName(c).getOrElse(c.name) else c.name

def nodeJson(n: StoredNode): String = {
  val p = n.propertiesMap
  def str(key: String): Option[String] = n match {
    case c: Call if key == "NAME" => Some(callName(c))
    case _ => Option(p.get(key)).map(_.toString)
  }
  def int(key: String): Option[Int] = Option(p.get(key)).collect { case i: Integer => i.intValue }
  val code = str("CODE").getOrElse("")
  val shortCode = if (code.length > 400) code.take(400) + "..." else code
  val fields = Seq(
    Some(s"\"id\":${n.id}"),
    Some(s"\"label\":${esc(n.label)}"),
    Some(s"\"code\":${esc(shortCode)}"),
    str("NAME").map(v => s"\"name\":${esc(v)}"),
    int("LINE_NUMBER").map(v => s"\"line\":$v"),
    int("ORDER").map(v => s"\"order\":$v"),
    int("ARGUMENT_INDEX").map(v => s"\"arg_index\":$v"),
    str("TYPE_FULL_NAME").map(v => s"\"type\":${esc(v)}"),
    str("CONTROL_STRUCTURE_TYPE").map(v => s"\"control\":${esc(v)}")
  ).flatten
  fields.mkString("{", ",", "}")
}

// mode=callgraph: every function defined in the project with the functions it calls by name.
def exportCallGraph(outFile: String) = {
  val out = new PrintWriter(outFile, "UTF-8")
  val methods = cpg.method.isExternal(false).filterNot(_.name.startsWith("<")).l
  val defined = methods.map(_.name).toSet
  // a name used as a value, not a local or parameter (`refOut`), and in C++ not a class member:
  // `data` in `return data;` inside a C++ method is the member, not the function `data()`
  val members = cpg.member.name.toSet
  val cxx = """.*\.(cc|cpp|cxx|hh|hpp|hxx)$"""
  // Only m's own code: the syntax tree of a file's <global> method holds every function of the
  // file. Joern also puts a reference to each function where it is defined, straight in the
  // file's block; a real use of a function's address is part of an expression or initializer.
  def refsOf(m: Method) = {
    val ids = m.ast.isIdentifier.filter(i => i.refOut.isEmpty && i.method.id == m.id).name.l
      .filterNot(n => m.filename.matches(cxx) && members.contains(n))
    val refs = m.ast.isMethodRef.filter(r => r.method.id == m.id)
      .filterNot(r => m.name == "<global>" && r.astParent.isInstanceOf[Block]).methodFullName.l
    (ids ++ refs).filter(defined.contains)
  }
  // tables of function pointers in global initializers (`Modules[] = {{"AAI", RegisterAAIImage}}`)
  // belong to no function: count them for every function of the same file, which reads them
  val globalRefs = cpg.method.nameExact("<global>").l.groupBy(_.filename)
    .map { case (file, ms) => file -> ms.flatMap(refsOf).distinct }
  out.print("{\"functions\":[")
  methods.zipWithIndex.foreach { case (m, i) =>
    if (i > 0) out.print(",")
    val callees = m.call.map(callName).filterNot(_.startsWith("<operator")).dedup.l.sorted
    out.print(s"{\"name\":${esc(m.name)},\"file\":${esc(m.filename)},\"line\":${m.lineNumber.getOrElse(0)},")
    out.print(s"\"line_end\":${m.lineNumberEnd.getOrElse(0)},\"signature\":${esc(m.signature)},")
    // static functions are visible in their own file only
    val static = m.modifier.modifierType.l.contains("STATIC") || m.code.trim.startsWith("static ")
    out.print(s"\"static\":$static,")
    out.print(callees.map(esc).mkString("\"calls\":[", ",", "],"))
    // functions whose address it takes (`entry->decoder = ReadXImage;`): callbacks it registers
    val refs = (refsOf(m) ++ globalRefs.getOrElse(m.filename, Nil)).filterNot(_ == m.name).distinct.sorted
    out.print(refs.map(esc).mkString("\"refs\":[", ",", "]"))
    out.print("}")
  }
  out.print("]}")
  out.close()
  println(s"exported the call graph of ${methods.size} functions to $outFile")
}

@main def exec(cpgFile: String, outFile: String, callees: String, mode: String = "callers") = {
  importCpg(cpgFile)
  if (mode == "callgraph") {
    exportCallGraph(outFile)
    sys.exit(0)
  }
  run.ossdataflow
  val names = callees.split(",").map(_.trim).filter(_.nonEmpty).toSeq
  // Functions that call a callee, and the callees' own definitions (for callee summaries).
  val wanted = names.toSet
  val callers = if (mode == "definitions") List() else
    (cpg.call.nameExact(names*).method.l ++
     cpg.call.nameExact("<operator>.pointerCall").filter(c => wanted.contains(callName(c))).method.l)
  // The callees' definitions, and the functions they hand a parameter on to (up to 3 calls
  // deep), so a callee summary can see a check made further down: consume(a, n) -> filter_consume.
  def handsOn(m: Method): List[Method] = {
    val params = m.parameter.name.toSet
    m.call.filter(c => c.argument.isIdentifier.name.l.exists(params.contains)).callee.isExternal(false).l
  }
  var definitions = cpg.method.nameExact(names*).isExternal(false).l
  var frontier = definitions
  for (_ <- 1 to 3) {
    frontier = frontier.flatMap(handsOn).distinctBy(_.id).filterNot(m => definitions.exists(_.id == m.id))
    definitions = definitions ++ frontier
  }
  val methods = (callers ++ definitions).distinctBy(_.id).sortBy(m => (m.filename, m.lineNumber.getOrElse(0)))
  val out = new PrintWriter(outFile, "UTF-8")
  // one function per line (JSON Lines), so the scan can read big projects one at a time
  methods.foreach { m =>
    val nodes = (m :: m.methodReturn :: m.ast.l).distinctBy(_.id)
    val ids = nodes.map(_.id).toSet
    val ast = nodes.flatMap(n => n._astOut.filter(c => ids.contains(c.id)).map(c => s"[${n.id},${c.id}]"))
    val cfg = nodes.flatMap(n => n._cfgOut.filter(c => ids.contains(c.id)).map(c => s"[${n.id},${c.id}]"))
    val ddg = nodes.flatMap(n => n.outE(EdgeTypes.REACHING_DEF).filter(e => ids.contains(e.dst.id))
      .map(e => s"[${n.id},${e.dst.id},${esc(String.valueOf(e.property))}]"))
    val conditions = m.controlStructure.l.flatMap(c => c.condition.l.map(cond => s"[${c.id},${cond.id}]"))
    val params = m.parameter.l.sortBy(_.index).map(p =>
      s"{\"name\":${esc(p.name)},\"type\":${esc(p.typeFullName)},\"index\":${p.index}}")
    out.print(s"{\"name\":${esc(m.name)},\"file\":${esc(m.filename)},\"line\":${m.lineNumber.getOrElse(0)},")
    out.print(s"\"line_end\":${m.lineNumberEnd.getOrElse(0)},\"signature\":${esc(m.signature)},")
    // static functions are visible in their own file only
    val static = m.modifier.modifierType.l.contains("STATIC") || m.code.trim.startsWith("static ")
    out.print(s"\"static\":$static,")
    out.print(s"\"entry\":${m.id},\"exit\":${m.methodReturn.id},")
    out.print(params.mkString("\"parameters\":[", ",", "],"))
    out.print(nodes.map(nodeJson).mkString("\"nodes\":[", ",", "],"))
    out.print(ast.mkString("\"ast\":[", ",", "],"))
    out.print(cfg.mkString("\"cfg\":[", ",", "],"))
    out.print(ddg.mkString("\"ddg\":[", ",", "],"))
    out.print(conditions.mkString("\"conditions\":[", ",", "]"))
    out.print("}\n")
  }
  out.close()
  println(s"exported ${methods.size} methods to $outFile")
}
