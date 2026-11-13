import com.sun.source.tree.*;
import com.sun.source.util.*;
import javax.tools.*;
import java.nio.file.*;
import java.util.*;
import java.util.regex.*;
import java.util.stream.*;

// Parse application sources only. No attribution, class loading, annotation processing or compilation.
public class JavaContext {
    record Unit(ClassTree tree, CompilationUnitTree file, String qualified, Map<String,String> imports) {}
    record Method(Unit owner, MethodTree tree) {}
    static final Pattern GUARD = Pattern.compile("\\bcanAccess\\(\\s*#([A-Za-z_$][\\w$]*)\\s*,\\s*authentication\\s*\\)");
    static String simple(String name) { return name.substring(name.lastIndexOf('.') + 1); }
    static boolean annotated(ModifiersTree modifiers, String annotation) {
        return modifiers.getAnnotations().stream().anyMatch(a -> simple(a.getAnnotationType().toString()).equals(annotation));
    }
    static String guard(MethodTree method) {
        for (var annotation : method.getModifiers().getAnnotations()) {
            if (!simple(annotation.getAnnotationType().toString()).equals("PreAuthorize")) continue;
            for (var argument : annotation.getArguments()) {
                Tree value = argument instanceof AssignmentTree a ? a.getExpression() : argument;
                if (value instanceof LiteralTree literal && literal.getValue() instanceof String expression) {
                    var match = GUARD.matcher(expression);
                    if (match.find()) return match.group(1);
                }
            }
        }
        return null;
    }
    static List<MethodInvocationTree> calls(Tree tree) {
        var result = new ArrayList<MethodInvocationTree>();
        if (tree != null) new TreeScanner<Void,Void>() {
            @Override public Void visitMethodInvocation(MethodInvocationTree call, Void ignored) {
                result.add(call); return super.visitMethodInvocation(call, ignored);
            }
            @Override public Void visitClass(ClassTree local, Void ignored) { return null; }
        }.scan(tree, null);
        return result;
    }
    static Map<String,String> fields(Unit unit) {
        var result = new HashMap<String,String>();
        for (Tree member : unit.tree().getMembers()) if (member instanceof VariableTree field)
            result.put(field.getName().toString(), field.getType().toString());
        return result;
    }
    static String fieldName(ExpressionTree expression) {
        if (expression instanceof IdentifierTree name) return name.getName().toString();
        if (expression instanceof MemberSelectTree member
                && member.getExpression() instanceof IdentifierTree owner
                && owner.getName().contentEquals("this")) return member.getIdentifier().toString();
        return null;
    }
    static boolean shadowed(ExpressionTree expression, Method method, Map<Method,Set<String>> cache) {
        if (!(expression instanceof IdentifierTree receiver)) return false;
        // Walk each method once; declaration scanning must not repeat for every call.
        return cache.computeIfAbsent(method, m -> {
            var names = new HashSet<String>();
            m.tree().getParameters().forEach(p -> names.add(p.getName().toString()));
            // Without attribution, conservatively skip any body declaring this name.
            new TreeScanner<Void,Void>() {
                @Override public Void visitVariable(VariableTree variable, Void ignored) {
                    names.add(variable.getName().toString());
                    return super.visitVariable(variable, ignored);
                }
                @Override public Void visitClass(ClassTree local, Void ignored) { return null; }
            }.scan(m.tree().getBody(), null);
            return names;
        }).contains(receiver.getName().toString());
    }
    static List<Method> methods(Unit unit) {
        return unit.tree().getMembers().stream().filter(m -> m instanceof MethodTree)
            .map(m -> new Method(unit, (MethodTree)m)).toList();
    }
    static List<Unit> resolve(String type, Unit caller, List<Unit> units) {
        String pkg = caller.file().getPackageName() == null ? "" : caller.file().getPackageName() + ".";
        String qualified = type.contains(".") ? type : caller.imports().getOrDefault(type, pkg + type);
        var exact = units.stream().filter(u -> u.qualified().equals(qualified)).toList();
        // Never bind an unrelated same-named class from another package.
        return exact;
    }
    static Object location(Unit unit, Tree tree, Trees trees, Path root) {
        long position = trees.getSourcePositions().getStartPosition(unit.file(), tree);
        return Map.of("file", root.relativize(Path.of(unit.file().getSourceFile().toUri())).toString(),
                      "line", unit.file().getLineMap().getLineNumber(position));
    }
    static String json(Object value) {
        if (value == null) return "null";
        if (value instanceof Map<?,?> map) return map.entrySet().stream()
            .map(e -> json(e.getKey().toString()) + ":" + json(e.getValue())).collect(Collectors.joining(",", "{", "}"));
        if (value instanceof Collection<?> list) return list.stream().map(JavaContext::json).collect(Collectors.joining(",", "[", "]"));
        if (value instanceof Number || value instanceof Boolean) return value.toString();
        StringBuilder result = new StringBuilder("\"");
        for (char c : value.toString().toCharArray()) {
            if (c == '"' || c == '\\') result.append('\\').append(c);
            else if (c < 32) result.append(String.format("\\u%04x", (int)c));
            else result.append(c);
        }
        return result.append('"').toString();
    }
    static int run(Path root) throws Exception {
        var compiler = ToolProvider.getSystemJavaCompiler();
        if (compiler == null) throw new IllegalStateException("JDK compiler unavailable");
        List<Path> files;
        try (var paths = Files.walk(root)) {
            files = paths.filter(p -> p.toString().endsWith(".java") && Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS))
                .filter(p -> StreamSupport.stream(root.relativize(p).spliterator(), false)
                    .noneMatch(part -> Set.of(".git", "target", "node_modules", ".venv").contains(part.toString())))
                .limit(10001).toList();
        }
        if (files.size() > 10000) throw new IllegalArgumentException("Java file budget exceeded");
        long bytes = 0;
        for (var file : files) {
            long size = Files.size(file);
            if (size > 8 * 1024 * 1024) throw new IllegalArgumentException("Java file size budget exceeded");
            bytes += size;
        }
        if (bytes > 128 * 1024 * 1024) throw new IllegalArgumentException("Java source budget exceeded");
        if (files.isEmpty()) {
            System.out.println(json(Map.of("status", "not_applicable", "java_files", 0, "findings", List.of())));
            return 0;
        }
        var diagnostics = new DiagnosticCollector<JavaFileObject>();
        try (var manager = compiler.getStandardFileManager(diagnostics, null, java.nio.charset.StandardCharsets.UTF_8)) {
            var task = (JavacTask)compiler.getTask(null, manager, diagnostics,
                List.of("-proc:none", "--release", "21"), null, manager.getJavaFileObjectsFromPaths(files));
            var units = new ArrayList<Unit>();
            for (var file : task.parse()) {
                var imports = new HashMap<String,String>();
                for (var imp : file.getImports()) if (!imp.isStatic()) {
                    String name = imp.getQualifiedIdentifier().toString(); imports.put(simple(name), name);
                }
                for (var declaration : file.getTypeDecls()) if (declaration instanceof ClassTree type) {
                    String prefix = file.getPackageName() == null ? "" : file.getPackageName() + ".";
                    units.add(new Unit(type, file, prefix + type.getSimpleName(), imports));
                }
            }
            var trees = Trees.instance(task);
            var findings = new ArrayList<Object>();
            var declarations = new HashMap<Method,Set<String>>();
            int candidates = 0, unresolved = 0, annotatedGuards = 0, recognizedGuards = 0;
            for (var caller : units) for (var method : methods(caller)) {
                if (annotated(method.tree().getModifiers(), "PreAuthorize")) annotatedGuards++;
                String checked = guard(method.tree());
                var pathParameters = method.tree().getParameters().stream()
                    .filter(p -> annotated(p.getModifiers(), "PathVariable")).map(p -> p.getName().toString()).toList();
                if (checked == null || !pathParameters.contains(checked)) continue;
                recognizedGuards++;
                for (var call : calls(method.tree().getBody())) {
                    if (!(call.getMethodSelect() instanceof MemberSelectTree select) || call.getArguments().size() != 1) continue;
                    String child = call.getArguments().getFirst().toString();
                    if (child.equals(checked) || !pathParameters.contains(child)) continue;
                    if (shadowed(select.getExpression(), method, declarations)) { candidates++; unresolved++; continue; }
                    String type = fields(caller).get(fieldName(select.getExpression()));
                    if (type == null) continue;
                    candidates++;
                    var targets = resolve(type, caller, units);
                    if (targets.size() != 1) { unresolved++; continue; }
                    var callees = methods(targets.getFirst()).stream().filter(m ->
                        m.tree().getName().contentEquals(select.getIdentifier()) && m.tree().getParameters().size() == 1).toList();
                    if (callees.size() != 1) { unresolved++; continue; }
                    var callee = callees.getFirst();
                    if (annotated(callee.tree().getModifiers(), "PreAuthorize") || annotated(callee.owner().tree().getModifiers(), "PreAuthorize")) {
                        unresolved++; continue;
                    }
                    String parameter = callee.tree().getParameters().getFirst().getName().toString();
                    for (var lookup : calls(callee.tree().getBody())) {
                        if (!(lookup.getMethodSelect() instanceof MemberSelectTree repositoryCall)) continue;
                        if (!repositoryCall.getIdentifier().contentEquals("findById") || lookup.getArguments().size() != 1
                            || !lookup.getArguments().getFirst().toString().equals(parameter)) continue;
                        if (shadowed(repositoryCall.getExpression(), callee, declarations)) { unresolved++; continue; }
                        String repositoryType = fields(callee.owner()).get(fieldName(repositoryCall.getExpression()));
                        if (repositoryType == null || !repositoryType.endsWith("Repository")) continue;
                        var finding = new LinkedHashMap<String,Object>();
                        finding.put("rule_id", "java-parent-guard-independent-child-lookup");
                        finding.put("status", "needs_validation");
                        finding.put("checked_parameter", checked); finding.put("loaded_parameter", child);
                        finding.put("caller", caller.qualified() + "." + method.tree().getName());
                        finding.put("callee", callee.owner().qualified() + "." + callee.tree().getName());
                        finding.put("guard", location(caller, method.tree(), trees, root));
                        finding.put("call", location(caller, call, trees, root));
                        finding.put("lookup", location(callee.owner(), lookup, trees, root));
                        findings.add(finding);
                    }
                }
            }
            long errors = diagnostics.getDiagnostics().stream().filter(d -> d.getKind() == Diagnostic.Kind.ERROR).count();
            System.out.println(json(Map.of("schema_version", 1, "status", errors == 0 ? "complete" : "incomplete",
                "java_files", files.size(), "parse_errors", errors, "candidate_calls", candidates,
                "unresolved_calls", unresolved, "annotated_method_guards", annotatedGuards,
                "recognized_guard_methods", recognizedGuards, "findings", findings)));
            return errors == 0 ? 0 : 2;
        }
    }
    public static void main(String[] args) {
        try { System.exit(run(Path.of(args[0]).toRealPath())); }
        catch (Exception error) {
            System.out.println(json(Map.of("status", "technical_error", "error_type", error.getClass().getSimpleName(), "findings", List.of())));
            System.exit(2);
        }
    }
}
