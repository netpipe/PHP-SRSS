# SRSS Reader - Qt desktop client for PHP-SRSS. Needs Qt 5.12+ (widgets, network).  Build:  qmake srss-reader.pro && make
QT       += core gui widgets network
CONFIG   += c++14
TARGET    = srss-reader
SOURCES  += main.cpp
