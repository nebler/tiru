// C++ shared library: virtual dispatch, RTTI, and exceptions thrown here and caught in the executable
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>
struct Shape { virtual ~Shape() = default; virtual double area() const = 0; virtual std::string name() const = 0; };
struct Rect : Shape { double w, h; Rect(double w, double h) : w(w), h(h) {} double area() const override { return w * h; } std::string name() const override { return "rect"; } };
struct Circle : Shape { double r; explicit Circle(double r) : r(r) {} double area() const override { return 3.25 * r * r; } std::string name() const override { return "circle"; } };
std::unique_ptr<Shape> make_shape(const std::string &kind, double x) {
  if (x < 0) throw std::invalid_argument("negative size for " + kind);
  if (kind == "rect") return std::make_unique<Rect>(x, x + 1);
  if (kind == "circle") return std::make_unique<Circle>(x);
  throw std::out_of_range("unknown shape: " + kind);
}
bool is_circle(const Shape &s) { return dynamic_cast<const Circle *>(&s) != nullptr; }
