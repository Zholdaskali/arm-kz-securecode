// Inert fixture: never built or executed.
class UnrelatedNone { static class Algorithm { static String none() { return "none"; } } String issue() { return Algorithm.none(); } }
