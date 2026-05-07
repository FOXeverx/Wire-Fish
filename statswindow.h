#pragma once

#include <QWidget>
#include <QTimer>
#include <QtCharts>
#include <deque>

#include "interface.h"
#include "protocol_registry.h"

class StatsWindow : public QWidget
{
    Q_OBJECT

public:
    explicit StatsWindow(QWidget *parent = nullptr);
    ~StatsWindow();
    void setRuntimeText(const QString &text);

protected:
    void closeEvent(QCloseEvent *event) override;   // 改为隐藏窗口

private slots:
    void onSample();   // 定期采样数据

private:
    void setupUI();
    void updateCharts();

    // IPv6 占比历史
    struct RatioPoint {
        qint64 ts_ms;
        double ratio;
    };
    std::deque<RatioPoint> ratioHistory;

    RatioPoint latestPoint;

    QTimer *timer;

    // 折线图（IPv6 占比）
    QChart *ratioChart;
    QLineSeries *ratioSeries;
    QValueAxis *ratioAxisX;
    QValueAxis *ratioAxisY;

    // 柱状图（协议数量）
    QChart *barChart;
    QBarSeries *barSeries;
    QBarSet *barSet;

    QLabel *runtimeLabel;
};
