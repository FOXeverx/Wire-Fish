#pragma once

#include <QMainWindow>
#include <QStandardItemModel>
#include <QSortFilterProxyModel>
#include <QTimer>
#include <QLineEdit>
#include <QComboBox>
#include <QTextEdit>
#include <QTableView>
#include <QSplitter>
#include <QPushButton>
#include <QMetaType>

#include "interface.h"
#include "protocol_registry.h"
#include "statswindow.h"
#include "pcap_loader.h"
#include "pcap_indexer.h"

// PacketFilterProxy 与之前保持一致
class PacketFilterProxy : public QSortFilterProxyModel
{
    Q_OBJECT
public:
    QString srcFilter;
    QString dstFilter;
    QString protoFilter;

    void reapplyFilter() { invalidateFilter(); }

protected:
    bool filterAcceptsRow(int row, const QModelIndex &parent) const override
    {
        auto m = sourceModel();
        if (!m) return true;

        QString src = m->index(row, 2).data().toString();
        QString dst = m->index(row, 3).data().toString();
        QString proto = m->index(row, 4).data().toString();

        if (!srcFilter.isEmpty() && !src.contains(srcFilter, Qt::CaseInsensitive))
            return false;
        if (!dstFilter.isEmpty() && !dst.contains(dstFilter, Qt::CaseInsensitive))
            return false;
        if (!protoFilter.isEmpty() && proto.compare(protoFilter, Qt::CaseInsensitive) != 0)
            return false;

        return true;
    }
};


class MainWindow : public QMainWindow
{
    Q_OBJECT

public:
    MainWindow(QWidget *parent = nullptr);
    ~MainWindow();

private slots:
    // UI actions
    void onSelectInterface();
    void onStartCapture();
    void onStopCapture();
    void onClearTable();
    void onTimerUpdate();
    void onApplyFilter();
    void onRowClicked(const QModelIndex &index);
    void onShowStats();
    void onLoadPcap();

    // 后台解析完成后，在main （GUI）线程中通过invokeMethod调用
    void onIndexParseDone(int indexer_idx,
                          const QString &detail,
                          const QString &raw,
                          const QString &src,
                          const QString &dst,
                          const QString &proto);

private:
    // GUI
    QComboBox *ifaceCombo;
    QPushButton *btnStart;
    QPushButton *btnStop;
    QPushButton *btnClear;
    QPushButton *btnShowStats;
    QPushButton *btnLoadPcap;

    QElapsedTimer runtimeTimer;   // 程序运行计时
    QTimer *runtimeUpdateTimer;

    qint64 globalPacketCounter = 0;

    QStandardItemModel *packetModel;
    PacketFilterProxy *proxyModel;
    QTimer *timer;

    // 过滤器
    QLineEdit *editSrc;
    QLineEdit *editDst;
    QComboBox *comboProto;

    // 详细信息
    QTextEdit *detailView;
    QTextEdit *rawView;

    // Table
    QTableView *table;

    // Stats window pointer
    StatsWindow *statsWindow;

    bool loadingPcap;

    void setupUI();
    void loadInterfaces();

    void addPacketToTable(const ParsedPacket &pkt, qint64 indexer_idx = -1, bool scroll = true);
};
