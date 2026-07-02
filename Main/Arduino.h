#pragma once

// ==========================================
// Basic Types
// ==========================================
typedef unsigned char byte; 
typedef bool boolean;
typedef unsigned int size_t;

// ==========================================
// Constants
// ==========================================
#define HIGH 0x1
#define LOW  0x0

#define INPUT 0x0
#define OUTPUT 0x1
#define INPUT_PULLUP 0x2

#define LSBFIRST 0
#define MSBFIRST 1

#define CHANGE 1
#define FALLING 2
#define RISING 3

// ==========================================
// Core Functions
// ==========================================
void setup(void);
void loop(void);

void pinMode(int pin, int mode);
void digitalWrite(int pin, int val);
int digitalRead(int pin);

int analogRead(int pin);
void analogWrite(int pin, int val);

unsigned long millis(void);
unsigned long micros(void);
void delay(unsigned long ms);
void delayMicroseconds(unsigned int us);

// ==========================================
// Basic Math Macros (No library needed)
// ==========================================
#define min(a,b) ((a)<(b)?(a):(b))
#define max(a,b) ((a)>(b)?(a):(b))
#define abs(x) ((x)>0?(x):-(x))
#define constrain(amt,low,high) ((amt)<(low)?(low):((amt)>(high)?(high):(amt)))

// ==========================================
// Minimal Serial Mock (No includes needed)
// ==========================================
class HardwareSerial {
public:
    void begin(unsigned long baud);
    int available(void);
    int read(void);
    size_t print(const char str[]);
    size_t print(int num);
    size_t println(const char str[]);
    size_t println(int num);
    size_t println(void);
};

extern HardwareSerial Serial;
