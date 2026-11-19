// Inert source-only parser regression: never built or executed.
class ModernSwitch {
    String choose(Object value) {
        return switch (value) {
            case null -> "empty";
            case String text -> text;
            case Integer number -> number.toString();
            default -> "other";
        };
    }
}
