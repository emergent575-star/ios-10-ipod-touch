int tdiv(int a, int b) { return a / b; }
unsigned tudiv(unsigned a, unsigned b) { return a % b; }
float tfma(float a, float b, float c) { return __builtin_fmaf(a, b, c); }
double dfma(double a, double b, double c) { return __builtin_fma(a, b, c); }
__attribute__((target("arm"))) int adiv(int a, int b) { return a / b + b / (a | 1); }
