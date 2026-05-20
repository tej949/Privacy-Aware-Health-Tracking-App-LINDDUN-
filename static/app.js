const ctx = document.getElementById('healthChart');

if (ctx) {

    new Chart(ctx, {

        type: 'line',

        data: {

            labels: [
                'Mon',
                'Tue',
                'Wed',
                'Thu',
                'Fri',
                'Sat',
                'Sun'
            ],

            datasets: [{

                label: 'Heart Rate',

                data: [
                    78,
                    80,
                    76,
                    82,
                    85,
                    79,
                    81
                ],

                tension: 0.4,

                fill: true
            }]
        },

        options: {

            responsive: true
        }
    });
}