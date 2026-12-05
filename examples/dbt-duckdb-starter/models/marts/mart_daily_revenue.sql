SELECT
    order_date,
    COUNT(order_id) AS order_count,
    SUM(net_amount) AS total_net_revenue
FROM {{ ref('stg_orders') }}
GROUP BY order_date
