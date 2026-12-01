package main
import ("testing"; "example.com/census")
func TestDependency(t *testing.T) { if census.Answer() != 42 { t.Fatal("dependency mismatch") } }
