#include <iostream>
#include <map>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>
struct Shape { virtual ~Shape() = default; virtual double area() const = 0; virtual std::string name() const = 0; };
std::unique_ptr<Shape> make_shape(const std::string &kind, double x);
bool is_circle(const Shape &s);
struct Guard { std::string n; ~Guard() { std::cout << "unwound " << n << "\n"; } };
static double nested(int depth) { Guard g{"depth " + std::to_string(depth)}; if (depth == 0) return make_shape("hexagon", 1)->area(); return nested(depth - 1); }
int main() {
  std::map<std::string, double> total;
  for (auto [k, x] : { std::pair{"rect", 2.0}, {"circle", 3.0}, {"rect", 0.5}, {"triangle", 1.0}, {"circle", -1.0} }) {
    try { auto s = make_shape(k, x); total[s->name()] += s->area(); std::cout << s->name() << " " << s->area() << (is_circle(*s) ? " (circle)" : "") << "\n"; }
    catch (const std::invalid_argument &e) { std::cout << "invalid_argument: " << e.what() << "\n"; }
    catch (const std::exception &e) { std::cout << "exception: " << e.what() << "\n"; }
  }
  for (auto &[k, v] : total) std::cout << k << " total " << v << "\n";
  try { nested(3); } catch (const std::out_of_range &e) { std::cout << "nested: " << e.what() << "\n"; }
  std::ostringstream os; os.precision(3); os << std::fixed << 22.0 / 7; std::cout << os.str() << "\n";
  try { throw 42; } catch (int v) { std::cout << "int " << v << "\n"; }
  return 0;
}
